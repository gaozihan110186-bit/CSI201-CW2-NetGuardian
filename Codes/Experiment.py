#!/usr/bin/env python3
"""Run an integrated demonstration and five independent performance trials."""
import argparse
import csv
import json
import os
import re
import signal
import socket
import statistics
import subprocess
import sys
import time
import traceback
import uuid
from contextlib import contextmanager
from pathlib import Path

from common import finite_positive, read_csv, timestamp, write_json
from config import (CONTROLLER_IP, CONTROLLER_PORT, TCP_SERVER_PORT, HOSTS,
                    NEW_FLOW_RATE_THRESHOLD, DETECTION_WINDOW_SECONDS, MITIGATION_SECONDS,
                    MONITOR_INTERVAL_SECONDS, STATS_TIMEOUT_SECONDS, INSTALL_TIMEOUT_SECONDS,
                    FORWARD_IDLE_TIMEOUT, POLICY_COOKIE, MITIGATION_DROP_PRIORITY,
                    SECURITY_EVIDENCE_ERROR)
from topology import create_network

PROJECT_DIR = Path(__file__).resolve().parent
TRAFFIC_SCRIPT = PROJECT_DIR / "traffic_generator.py"
METRICS = ("average_rtt_ms", "average_active_flows", "intrusion_detection_time_ms",
           "mitigation_response_time_ms")


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def wait_until(predicate, timeout, reason):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(0.05)
    raise TimeoutError(reason)


def load_json(path):
    path = Path(path)
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def stop_process(process):
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)


def command_output(result, folder, label, *, strict=False):
    """Preserve undecodable command bytes; never repair structured evidence."""
    raw = result.stdout
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raw_path = folder / (label + "_" + uuid.uuid4().hex + ".bin")
        raw_path.write_bytes(raw)
        if strict:
            # OVS flow and protocol evidence must remain trustworthy.
            raise RuntimeError(f"Invalid UTF-8 in {label}; raw output: {raw_path.name}") from exc
        return raw.decode("utf-8", errors="backslashreplace") + (
            f"\n[Non-UTF-8 command output saved to {raw_path.name}]\n")


class Session:
    """Own each child, log and Mininet instance through startup and teardown."""
    def __init__(self, folder, settings):
        self.folder = folder
        self.settings = settings
        self.net = None
        self.ryu = None
        self.children = []
        self.handles = []
        self.cleanup_errors = []
        self.sequence = 0

    def open_log(self, name):
        handle = (self.folder / name).open("w", encoding="utf-8")
        self.handles.append(handle)
        return handle

    def startup_stage(self, stage):
        with (self.folder / "startup.log").open("a", encoding="utf-8") as handle:
            handle.write(timestamp()["iso"] + " " + stage + "\n")

    def start(self):
        self.startup_stage("Checking controller port")
        # Make sure the controller port is free.
        try:
            with socket.create_connection((CONTROLLER_IP, CONTROLLER_PORT), timeout=0.3):
                raise RuntimeError("Controller port already in use; stop the earlier session first")
        except (ConnectionRefusedError, socket.timeout):
            pass
        self.startup_stage("Inspecting existing OVS bridges")
        bridges = subprocess.run(["ovs-vsctl", "list-br"], stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, timeout=3)
        bridge_output = command_output(bridges, self.folder, "startup_ovs_bridges")
        (self.folder / "startup_ovs_bridges.txt").write_text(bridge_output, encoding="utf-8")
        require(bridges.returncode == 0, "Cannot inspect OVS bridges before startup")
        # Bridge names being checked are ASCII. Inspect original bytes, not a
        # lossy decoding, so unrelated non-UTF-8 names cannot abort startup.
        require(not set(bridges.stdout.split()) & {b"s1", b"s2", b"s3"},
                "Existing s1/s2/s3 bridges must be stopped by their owner before this run")
        env = os.environ.copy()
        env.update(self.settings["environment"])
        # Add the project directory to the Ryu module search path.

        existing_pythonpath = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = str(PROJECT_DIR) + (os.pathsep + existing_pythonpath if existing_pythonpath else "")
        self.startup_stage("Starting Ryu controller")
        self.ryu = subprocess.Popen(
            ["ryu-manager", "--ofp-listen-host", CONTROLLER_IP, "--ofp-tcp-listen-port",
             str(CONTROLLER_PORT), "monitoring", "controller"],
            cwd=str(PROJECT_DIR), env=env, stdout=self.open_log("ryu.log"), stderr=subprocess.STDOUT)

        def listening():
            require(self.ryu.poll() is None, "Ryu exited during startup; inspect ryu.log")
            try:
                with socket.create_connection((CONTROLLER_IP, CONTROLLER_PORT), timeout=0.3):
                    return True
            except OSError:
                return False

        self.startup_stage("Waiting for Ryu listener")
        wait_until(listening, 20, "Ryu listener did not become ready")
        self.startup_stage("Creating Mininet network")
        self.net = create_network()
        self.startup_stage("Starting h7 TCP echo service")
        self.start_host("h7", ["--server", "--listen-port", str(TCP_SERVER_PORT)], "tcp_server")
        self.startup_stage("Checking baseline host connectivity")
        wait_until(lambda: self.probe("h1", "h7")["ok"], 8, "h7 echo service unavailable from h1")
        require(self.probe("h8", "h7")["ok"], "h8 TCP baseline unavailable")
        require(self.probe("h6", "h1", expect_service=False)["ok"], "h6 unrelated IPv4 baseline failed")
        def monitoring_ready():
            rounds = self.complete_rounds()
            # The first sample sets the baseline; later samples provide byte deltas.
            return len(rounds) >= 2 and rounds[-1]["traffic_valid"] == "1"

        self.startup_stage("Waiting for valid monitoring rounds")
        wait_until(monitoring_ready, 10, "All-switch monitoring/port deltas not ready")
        self.startup_stage("Capturing startup switch evidence")
        self.capture_switches("startup_switches.txt")
        self.startup_stage("Startup complete")

    def start_host(self, host_name, arguments, label):
        self.sequence += 1
        prefix = f"{label}_{self.sequence}"
        result_file = self.folder / (prefix + ".json")
        args = ["python3", str(TRAFFIC_SCRIPT), *map(str, arguments),
                "--run-id", self.settings["run_id"], "--result-file", str(result_file)]
        process = self.net.get(host_name).popen(
            args, stdout=self.open_log(prefix + ".log"), stderr=subprocess.STDOUT)
        self.children.append(process)
        return process, result_file

    def command(self, host_name, args, label, timeout=15):
        process = self.net.get(host_name).popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.children.append(process)
        try:
            output, _unused = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            stop_process(process)
            raise TimeoutError(f"{label} timed out")
        text = output.decode(errors="replace") if isinstance(output, bytes) else output
        (self.folder / (label + ".txt")).write_text(text, encoding="utf-8")
        return process.returncode, text

    def probe(self, host, destination, expect_service=True):
        if not expect_service:
            code, output = self.command(host, ["ping", "-n", "-c", "2", "-W", "1",
                                                HOSTS[destination]["ip"]], "baseline_" + host + destination)
            return {"ok": code == 0 and " 0% packet loss" in output, "reason": output}
        process, path = self.start_host(host, ["--mode", "probe", "--dst", HOSTS[destination]["ip"],
                                               "--port", str(TCP_SERVER_PORT),
                                               "--connect-timeout", "0.6"], "probe_" + host)
        process.wait(timeout=3)
        result = load_json(path)
        require(result is not None, "Probe process did not return structured evidence")
        require(result["return_code"] == process.returncode, "Probe result/status disagree")
        return result

    def traffic(self, host, mode, rate, duration, label, start_file=None):
        args = ["--mode", mode, "--dst", HOSTS["h7"]["ip"], "--port", TCP_SERVER_PORT,
                "--rate", rate, "--duration", duration]
        if start_file:
            args += ["--start-file", start_file]
        return self.start_host(host, args, label)

    def complete_rounds(self):
        return [row for row in read_csv(self.folder / "monitor_rounds.csv")
                if row["run_id"] == self.settings["run_id"] and row["complete"] == "1"]

    def ovs(self, arguments, label):
        result = subprocess.run(arguments, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=3)
        with (self.folder / label).open("a", encoding="utf-8") as handle:
            handle.write(" ".join(arguments) + "\n")
            output = command_output(result, self.folder, "ovs_evidence",
                                    strict=result.returncode == 0)
            handle.write(output + "\n")
        require(result.returncode == 0, "OVS evidence command failed: " + output)
        return output

    def capture_switches(self, label):
        for switch in ("s1", "s2", "s3"):
            protocol = self.ovs(["ovs-vsctl", "get", "bridge", switch, "protocols"], label)
            require("OpenFlow13" in protocol, switch + " missing OF1.3")
            endpoint = self.ovs(["ovs-vsctl", "get-controller", switch], label)
            require(f"{CONTROLLER_IP}:{CONTROLLER_PORT}" in endpoint, switch + " controller differs")
            self.ovs(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", switch], label)

    def drop_rule(self, cookie, label, priority=MITIGATION_DROP_PRIORITY, source="h8"):
        output = self.ovs(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s3",
                           f"cookie=0x{cookie:x}/0xffffffffffffffff"], label)
        lines = [line for line in output.splitlines() if f"cookie=0x{cookie:x}," in line]
        if not lines:
            return None
        require(len(lines) == 1, "Cookie readback returned multiple rules")
        line = lines[0]
        require(f"priority={priority}," in line and f"nw_src={HOSTS[source]['ip']}" in line
                and f"nw_dst={HOSTS['h7']['ip']}" in line and "actions=drop" in line,
                "Readback rule does not match expected DROP")
        if source == "h8":
            require(",tcp," in line and f"hard_timeout={self.settings['mitigation']}" in line,
                    "Mitigation protocol/finite timeout mismatch")
        packet_count = re.search(r"n_packets=(\d+)", line)
        duration = re.search(r"duration=([\d.]+)s", line)
        require(packet_count is not None and duration is not None, "DROP counters/duration missing")
        return {"packets": int(packet_count.group(1)), "duration": float(duration.group(1)), "raw": line}

    def close(self):
        for process in reversed(self.children):
            try:
                stop_process(process)
            except Exception as exc:
                self.cleanup_errors.append(str(exc))
        try:
            if self.net is not None:
                self.net.stop()
        except Exception as exc:
            self.cleanup_errors.append("Mininet cleanup: " + str(exc))
        try:
            stop_process(self.ryu)
        except Exception as exc:
            self.cleanup_errors.append("Ryu cleanup: " + str(exc))
        for handle in self.handles:
            handle.close()
        write_json(self.folder / "cleanup.json", {"errors": self.cleanup_errors})


@contextmanager
def session(folder, settings):
    owner = Session(folder, settings)
    try:
        owner.start()
        yield owner
    finally:
        owner.close()


def security_rows(owner):
    require(not (owner.folder / SECURITY_EVIDENCE_ERROR).exists(),
            "Security evidence is incomplete; inspect ryu.log")
    return [row for row in read_csv(owner.folder / "security_events.csv")
            if row["run_id"] == owner.settings["run_id"]]


def measure_rtt(owner):
    # Send two warm-up pings, then measure RTT with five pings.
    code, _output = owner.command("h1", ["ping", "-n", "-c", "2", "-W", "1", HOSTS["h7"]["ip"]],
                                  "rtt_warmup")
    require(code == 0, "RTT warm-up failed")
    start = timestamp()
    code, output = owner.command("h1", ["ping", "-n", "-c", "5", "-W", "1", HOSTS["h7"]["ip"]], "rtt")
    received = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", output)
    average = re.search(r"(?:rtt|round-trip) min/avg/max/(?:mdev|stddev) = [\d.]+/([\d.]+)/", output)
    evidence = {"start": start, "end": timestamp(), "exit_code": code,
                "transmitted": int(received.group(1)) if received else None,
                "received": int(received.group(2)) if received else None,
                "average_rtt_ms": float(average.group(1)) if average else None}
    write_json(owner.folder / "rtt_measurement.json", evidence)
    require(code == 0 and evidence["transmitted"] == 5 and evidence["received"] == 5
            and average is not None, "RTT measurement incomplete or contains packet loss")
    return evidence["average_rtt_ms"]


def low_rate_and_policy(owner):
    # Check h2-h5 as well as h1, which was tested at startup.
    for host in ("h2", "h3", "h4", "h5"):
        require(owner.probe(host, "h7")["ok"], f"Authorized TCP access failed: {host} to h7")
    before = owner.drop_rule(POLICY_COOKIE, "guest_policy.txt", 100, "h6")
    require(before is not None, "Guest DROP absent")
    code, output = owner.command("h6", ["ping", "-n", "-c", "2", "-W", "1", HOSTS["h7"]["ip"]],
                                 "guest_denied")
    after = owner.drop_rule(POLICY_COOKIE, "guest_policy.txt", 100, "h6")
    require(code == 1 and "100% packet loss" in output and after
            and after["packets"] > before["packets"], "Guest denial lacks matching DROP counter evidence")
    start = time.monotonic()
    rate = min(2.0, owner.settings["threshold"] / 4)
    process, path = owner.traffic("h8", "new-flows", rate, max(3, 2 / rate), "low_rate")
    process.wait(timeout=max(3, 2 / rate) + 5)
    result = load_json(path)
    require(result and result["successes"] >= 2 and result["failures"] == 0
            and process.returncode == 0, "Low-rate workload did not reach TCP echo service")
    grace = owner.settings["window"] + owner.settings["interval"] + STATS_TIMEOUT_SECONDS + 1.5
    time.sleep(grace)
    rows = [row for row in read_csv(owner.folder / "ids_windows.csv")
            if float(row["end_monotonic"]) >= start]
    require(sum(int(row["confirmed"]) for row in rows) >= result["successes"],
            "Low-rate traffic lacks IDS statistics confirmation")
    require(all(int(row["unconfirmed"]) == 0 for row in rows), "Unconfirmed low-rate candidates")
    require(not security_rows(owner), "Low-rate traffic triggered security action")
    owner.capture_switches("policy_and_low_rate_switches.txt")


def attack_and_verify(owner):
    marker_path = owner.folder / "abnormal_start.json"
    high, result_path = owner.traffic("h8", "new-flows", owner.settings["high_rate"],
                                       owner.settings["high_duration"], "high_rate", marker_path)
    timeout = owner.settings["high_duration"] + owner.settings["window"] + 5

    def confirmed():
        rows = security_rows(owner)
        require(not any(row["event_type"] == "MITIGATION_FAILED" for row in rows),
                "Mitigation transaction failed; inspect security_events.csv")
        matches = [row for row in rows if row["event_type"] == "MITIGATION_CONFIRMED"]
        return matches[0] if matches else None

    try:
        installation = wait_until(confirmed, timeout, "No confirmed mitigation from high-rate traffic")
    finally:
        stop_process(high)
    result = load_json(result_path)
    marker = load_json(marker_path)
    require(result and marker and marker["run_id"] == owner.settings["run_id"],
            "Generator start/workload evidence missing")
    require(result["attempts"] > owner.settings["threshold"] * owner.settings["window"],
            "High-rate workload did not generate enough distinct attempts")
    alerts = [row for row in security_rows(owner) if row["event_id"] == installation["event_id"]
              and row["event_type"] == "MITIGATION_REQUESTED"]
    require(len(alerts) == 1, "Alert/install correlation failed")
    alert = alerts[0]
    started = float(marker["monotonic"])
    detected = float(alert["detection_monotonic"])
    require(started <= detected <= float(installation["monotonic"]), "Invalid timing order")
    require(float(alert["flow_rate_per_second"]) > owner.settings["threshold"], "Alert rate invalid")
    cookie = int(installation["cookie"])
    before = owner.drop_rule(cookie, "active_drop.txt")
    require(before and before["duration"] < owner.settings["mitigation"] - 2,
            "DROP absent or insufficient active time for verification")
    blocked = owner.probe("h8", "h7")
    legitimate = owner.probe("h1", "h7")
    after = owner.drop_rule(cookie, "active_drop.txt")
    checks = {"h8_probe": blocked, "legitimate_tcp": legitimate,
              "before_rule": before, "after_rule": after, "checked": timestamp()}
    write_json(owner.folder / "mitigation_checks.json", checks)
    require(not blocked["ok"] and blocked["reason"] == "timeout"
            and legitimate["ok"] and after and after["packets"] > before["packets"],
            "Blocking not attributable to an active matching DROP and a healthy TCP service")
    remaining = owner.settings["mitigation"] - after["duration"] + 0.5
    time.sleep(max(0, remaining))
    require(owner.drop_rule(cookie, "recovery_drop.txt") is None, "DROP remained beyond finite timeout")
    restored = owner.probe("h8", "h7")
    write_json(owner.folder / "recovery.json", restored)
    require(restored["ok"], "h8 failed TCP recovery after confirmed DROP expiry")
    wait_until(lambda: any(
        row["event_id"] == installation["event_id"] and row["event_type"] == "MITIGATION_EXPIRED"
        for row in security_rows(owner)
    ), 2, "Missing security evidence for mitigation expiry")
    diagnostic_rows = [row for row in read_csv(owner.folder / "ids_windows.csv")
                       if started <= float(row["end_monotonic"]) <= time.monotonic()]
    require(diagnostic_rows and all(int(row["unconfirmed"]) == 0 for row in diagnostic_rows),
            "Attack interval has unconfirmed SYN candidates; inspect ids_windows.csv")
    return {"intrusion_detection_time_ms": (detected - started) * 1000,
            "mitigation_response_time_ms": float(installation["mitigation_response_ms"])}


def active_flow_average(owner, started, ended):
    rows = [row for row in read_csv(owner.folder / "monitor_rounds.csv")
            if row["run_id"] == owner.settings["run_id"]
            and float(row["request_monotonic"]) >= started
            and float(row["completed_monotonic"]) <= ended]
    require(rows and all(row["complete"] == "1" for row in rows),
            "Metric interval contains missing/incomplete all-switch rounds")
    require(len(rows) >= 2, "Insufficient complete flow snapshots")
    # Require valid port deltas as well as complete switch replies.


    invalid_polls = [row["poll_id"] for row in rows if row["traffic_valid"] != "1"]
    require(not invalid_polls, "Invalid port statistics in metric interval: polls "
            + ", ".join(invalid_polls))
    samples = [(int(row["poll_id"]), float(row["request_monotonic"]),
                float(row["completed_monotonic"])) for row in rows]
    require(all(request <= completion for _, request, completion in samples),
            "Flow snapshot completion precedes its request")
    # Allow for statistics reply delays when checking sampling gaps.
    max_gap = owner.settings["interval"] + STATS_TIMEOUT_SECONDS + 0.25
    require(samples[0][1] - started <= max_gap and ended - samples[-1][2] <= max_gap,
            "Flow snapshots do not cover the start or end of the metric interval")
    for previous, current in zip(samples, samples[1:]):
        require(current[0] == previous[0] + 1 and previous[2] <= current[1]
                and current[1] - previous[1] <= max_gap,
                "Missing or delayed flow snapshots within the metric interval")
    write_json(owner.folder / "active_flow_measurement.json", {
        "start_monotonic": started, "end_monotonic": ended,
        "max_gap_seconds": max_gap,
        "poll_ids": [row["poll_id"] for row in rows],
        "definition": "arithmetic mean of complete s1+s2+s3 non-table-miss snapshots"})
    return statistics.mean(int(row["active_flows"]) for row in rows)


def execute_session(folder, settings, demonstration=False):
    record = {"run_id": settings["run_id"], "valid": False, "reason": "",
              "started": timestamp(), "settings": settings, "metrics": {}}
    owner = None
    write_json(folder / "settings.json", settings)
    try:
        with session(folder, settings) as owner:
            if demonstration:
                low_rate_and_policy(owner)
                process, path = owner.traffic("h1", "icmp", 2, 3, "icmp")
                process.wait(timeout=10)
                icmp = load_json(path)
                require(process.returncode == 0 and icmp and icmp["return_code"] == 0
                        and icmp["transmitted"] == icmp["received"] == icmp["expected_packets"] == 6
                        and icmp["packet_loss_percent"] == 0,
                        "ICMP workload incomplete or contains packet loss")
            metric_start = time.monotonic()
            record["metrics"]["average_rtt_ms"] = measure_rtt(owner)
            process, path = owner.traffic("h1", "tcp", 2, 3, "normal_tcp")
            process.wait(timeout=10)
            normal = load_json(path)
            require(normal and normal["successes"] > 0 and normal["failures"] == 0
                    and process.returncode == 0, "Normal TCP workload failed")
            record["metrics"].update(attack_and_verify(owner))
            metric_end = time.monotonic()
            record["metrics"]["average_active_flows"] = active_flow_average(owner, metric_start, metric_end)
        require(not owner.cleanup_errors, "Session cleanup failed")
        require(not (folder / SECURITY_EVIDENCE_ERROR).exists(),
                "Security evidence is incomplete; inspect ryu.log")
        record["valid"] = True
    except Exception as exc:
        record["valid"] = False
        record["reason"] = type(exc).__name__ + ": " + str(exc)
        (folder / "exception_traceback.log").write_text(traceback.format_exc(),
                                                       encoding="utf-8", errors="backslashreplace")
    except BaseException as exc:
        record["valid"] = False
        record["reason"] = "Interrupted: " + type(exc).__name__
        raise
    finally:
        cleanup = load_json(folder / "cleanup.json")
        record["cleanup_ok"] = bool(cleanup is not None and not cleanup["errors"])
        if not record["cleanup_ok"]:
            record["valid"] = False
            record["reason"] += "; cleanup incomplete"
        record["finished"] = timestamp()
        write_json(folder / "result.json", record)
    return record


def write_summary(folder, records, plots_complete=False):
    fields = ["run_id", "valid", "reason", *METRICS]
    with (folder / "performance_metrics.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for record in records:
            writer.writerow({"run_id": record["run_id"], "valid": record["valid"],
                             "reason": record["reason"], **record["metrics"]})
    measurements_complete = len(records) == 5 and all(record["valid"] and all(
        key in record["metrics"] for key in METRICS) for record in records)
    complete = measurements_complete and plots_complete
    summary = {"assessment_complete": complete, "plots_complete": plots_complete,
               "required_valid_runs": 5,
               "valid_runs": sum(record["valid"] for record in records), "metrics": {}}
    for metric in METRICS:
        values = [record["metrics"][metric] for record in records
                  if record["valid"] and metric in record["metrics"]]
        summary["metrics"][metric] = {"valid_measurements": len(values),
                "mean": statistics.mean(values) if measurements_complete else None,
                "standard_deviation": statistics.stdev(values) if measurements_complete else None}
    write_json(folder / "performance_summary.json", summary)
    with (folder / "performance_summary.csv").open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["metric", "valid_measurements", "required_runs", "mean", "standard_deviation",
                         "assessment_complete"])
        for metric, row in summary["metrics"].items():
            writer.writerow([metric, row["valid_measurements"], 5, row["mean"],
                             row["standard_deviation"], complete])
    return complete


def generate_session_plots(folder):
    required_plots = ("active_flows_over_time.svg", "traffic_volume_over_time.svg")
    output = ""
    error = ""
    try:
        result = subprocess.run([sys.executable, str(PROJECT_DIR / "monitoring.py"), "--plot",
                                 "--input-dir", str(folder)],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=20)
        output = command_output(result, folder, "plot_output")
        if result.returncode != 0:
            error = f"plotting process exited with code {result.returncode}"
        else:
            missing = [name for name in required_plots
                       if not (folder / name).is_file() or (folder / name).stat().st_size == 0]
            if missing:
                error = "missing or empty plot files: " + ", ".join(missing)
    except (OSError, subprocess.TimeoutExpired) as exc:
        error = str(exc)
    log = folder / "plot_generation.log"
    if error:
        output += f"\nPlotting failed: {error}\n"
    log.write_text(output, encoding="utf-8")
    return error


def settings_for(args, folder):
    identifier = folder.name
    return {"run_id": identifier, "threshold": args.threshold, "window": args.window,
            "mitigation": args.mitigation, "interval": args.monitor_interval,
            "high_rate": args.high_rate, "high_duration": args.high_duration,
            "controller": f"{CONTROLLER_IP}:{CONTROLLER_PORT}",
            "environment": {"NETGUARDIAN_OUTPUT_DIR": str(folder), "NETGUARDIAN_RUN_ID": identifier,
                "NETGUARDIAN_FLOW_RATE_THRESHOLD": str(args.threshold),
                "NETGUARDIAN_DETECTION_WINDOW": str(args.window),
                "NETGUARDIAN_MITIGATION_SECONDS": str(args.mitigation),
                "NETGUARDIAN_MONITOR_INTERVAL": str(args.monitor_interval)}}


def _main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--threshold", type=float, default=NEW_FLOW_RATE_THRESHOLD)
    parser.add_argument("--window", type=float, default=DETECTION_WINDOW_SECONDS)
    parser.add_argument("--mitigation", type=int, default=MITIGATION_SECONDS)
    parser.add_argument("--monitor-interval", type=float, default=MONITOR_INTERVAL_SECONDS)
    parser.add_argument("--high-rate", type=float, default=30)
    parser.add_argument("--high-duration", type=float, default=6)
    args = parser.parse_args()
    try:
        for value in (args.threshold, args.window, args.monitor_interval, args.high_rate, args.high_duration):
            finite_positive(value)
        require(args.runs == 5, "Coursework quantitative evaluation requires exactly five trials")
        require(INSTALL_TIMEOUT_SECONDS + 2 < args.mitigation <= 65535, "Invalid mitigation duration")
        require(args.monitor_interval + STATS_TIMEOUT_SECONDS < FORWARD_IDLE_TIMEOUT,
                "Poll interval plus timeout must remain below learned idle expiry")
        require(args.high_rate > args.threshold, "High rate must exceed threshold")
        require(args.high_duration >= 2 * args.window, "High workload must cover at least two IDS windows")
        require(os.geteuid() == 0, "Mininet experiment must run as root in the course VM")
    except (ValueError, RuntimeError) as exc:
        parser.error(str(exc))
    signal.signal(signal.SIGTERM, lambda *_args: sys.exit("Interrupted by SIGTERM"))
    folder = PROJECT_DIR / "results" / ("experiment_" + uuid.uuid4().hex)
    folder.mkdir(parents=True, exist_ok=False)
    records = []
    session_folders = []
    plot_errors = []
    try:
        demo = folder / ("functional_" + uuid.uuid4().hex)
        demo.mkdir()
        session_folders.append(demo)
        demonstration = execute_session(demo, settings_for(args, demo), demonstration=True)
        require(demonstration["valid"], "Integrated demonstration failed: " + demonstration["reason"])
        for number in range(1, 6):
            trial = folder / (f"run_{number}_" + uuid.uuid4().hex)
            trial.mkdir()
            session_folders.append(trial)
            record = execute_session(trial, settings_for(args, trial))
            records.append(record)
            write_summary(folder, records)
            print(trial.name, "valid" if record["valid"] else record["reason"], flush=True)
            require(record["cleanup_ok"], "Stopping after cleanup failure to protect subsequent trials")
    finally:
        for session_folder in session_folders:
            try:
                error = generate_session_plots(session_folder)
            except OSError as exc:
                error = f"could not save plot diagnostics: {exc}"
            if error:
                plot_errors.append(session_folder.name)
                print(f"{session_folder.name}: plot evidence failed ({error})", file=sys.stderr)
        plots_complete = len(session_folders) == 6 and not plot_errors
        complete = write_summary(folder, records, plots_complete)
        print("Evidence directory", folder)
    require(not plot_errors, "Plot evidence incomplete. Inspect plot_generation.log in the reported sessions.")
    require(complete, "Five valid complete trials were not obtained. Inspect results and rerun after correction.")


def main():
    import fcntl
    with open("/tmp/netguardian-coursework.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Another NetGuardian experiment runner owns the VM session")
        _main()


if __name__ == "__main__":
    main()
