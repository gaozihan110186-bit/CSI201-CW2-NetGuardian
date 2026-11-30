#!/usr/bin/env python3
"""ICMP, TCP payload writes, distinct TCP attempts, and an echo sink.

TCP modes pace application operations. Achieved attempt/write rates are reported.
TCP framing, retransmission and ACK behavior determine the wire packet rate.
"""
import argparse
import ipaddress
import math
import os
import re
import signal
import socket
import subprocess
import threading
import time

from common import finite_positive, timestamp, write_json
from config import RUN_ID, TCP_SERVER_PORT

STOP = threading.Event()


def run_icmp(destination, rate, duration):
    expected = max(1, math.ceil(rate * duration))
    command = ["ping", "-n", "-c", str(expected),
               "-i", str(1 / rate), "-W", "1", destination]
    started = time.monotonic()
    # Use English ping output for the summary parser.
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=duration + 5,
                            env={**os.environ, "LC_ALL": "C"})
    print(result.stdout, end="")
    summary = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", result.stdout)
    transmitted = int(summary.group(1)) if summary else None
    received = int(summary.group(2)) if summary else None
    loss = 100 * (transmitted - received) / transmitted if transmitted else None
    # A zero exit code alone does not guarantee zero packet loss.
    ok = result.returncode == 0 and transmitted == expected and received == expected
    return {"mode": "icmp", "elapsed_seconds": time.monotonic() - started,
            "expected_packets": expected, "transmitted": transmitted,
            "received": received, "packet_loss_percent": loss,
            "ping_exit_code": result.returncode,
            "return_code": 0 if ok else (result.returncode or 1)}


def exchange(client, payload):
    client.sendall(payload)
    received = bytearray()
    while len(received) < len(payload):
        data = client.recv(len(payload) - len(received))
        if not data:
            raise ConnectionError("TCP echo service closed before acknowledging payload")
        received.extend(data)
    if bytes(received) != payload:
        raise ConnectionError("Unexpected TCP service response")


def run_tcp(destination, port, rate, duration, payload_size, connect_timeout,
            new_flows, start_file=None, run_id=RUN_ID):
    payload = b"N" * payload_size
    attempts = successes = failures = skipped = 0
    errors = {}
    started = time.monotonic()
    deadline = started + duration
    next_send = started
    first_attempt = None
    client = None
    try:
        if not new_flows:
            client = socket.create_connection((destination, port), timeout=connect_timeout)
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        while time.monotonic() < deadline and not STOP.is_set():
            remaining = next_send - time.monotonic()
            if remaining > 0:
                time.sleep(min(remaining, max(0, deadline - time.monotonic())))
            if time.monotonic() >= deadline:
                break
            if new_flows:
                client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                client.settimeout(min(connect_timeout, max(0.001, deadline - time.monotonic())))
                # Let the OS choose a source port before recording the connection attempt.
                client.bind(("0.0.0.0", 0))
            attempts += 1
            if first_attempt is None:
                first_attempt = timestamp()
                first_attempt.update({"run_id": run_id, "destination_ip": destination,
                                      "destination_port": port,
                                      "source_port": client.getsockname()[1],
                                      "meaning": "immediately before first TCP connect attempt"})
            try:
                if new_flows:
                    client.connect((destination, port))
                exchange(client, payload)
                successes += 1
            except OSError as exc:
                failures += 1
                reason = type(exc).__name__ + ": " + str(exc)
                errors[reason] = errors.get(reason, 0) + 1
            finally:
                if start_file and attempts == 1:
                    write_json(start_file, first_attempt)
                if new_flows:
                    client.close()
                    client = None
            next_send += 1 / rate
            now = time.monotonic()
            # Skip missed send times to avoid a burst of extra attempts.
            if next_send < now:
                missed = math.floor((now - next_send) * rate) + 1
                skipped += missed
                next_send += missed / rate
    except OSError as exc:
        errors[type(exc).__name__ + ": " + str(exc)] = 1
        failures += 1
    finally:
        if client is not None:
            client.close()
    elapsed = time.monotonic() - started
    return {"mode": "new-flows" if new_flows else "tcp", "attempts": attempts,
            "successes": successes, "failures": failures, "skipped_slots": skipped,
            "configured_operations_per_second": rate, "elapsed_seconds": elapsed,
            "achieved_operations_per_second": attempts / elapsed,
            "first_attempt": first_attempt, "errors": errors,
            "return_code": 0 if successes else 1}


def tcp_probe(destination, port, timeout):
    try:
        with socket.create_connection((destination, port), timeout=timeout) as client:
            exchange(client, b"NetGuardian probe")
        return {"ok": True, "reason": "TCP connect and echo succeeded", "return_code": 0}
    except socket.timeout as exc:
        return {"ok": False, "reason": "timeout", "detail": str(exc), "return_code": 2}
    except OSError as exc:
        return {"ok": False, "reason": type(exc).__name__, "detail": str(exc), "return_code": 1}


def run_server(address, port):
    stopped = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_args: stopped.set())
    signal.signal(signal.SIGINT, lambda *_args: stopped.set())
    connections = set()
    lock = threading.Lock()

    def handle(connection):
        try:
            connection.settimeout(0.5)
            while not stopped.is_set():
                try:
                    data = connection.recv(65536)
                except socket.timeout:
                    continue
                if not data:
                    break
                connection.sendall(data)
        except OSError:
            pass
        finally:
            connection.close()
            with lock:
                connections.discard(connection)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((address, port))
        server.listen(256)
        server.settimeout(0.5)
        print(f"TCP_SERVER_LISTENING {address}:{port}", flush=True)
        try:
            while not stopped.is_set():
                try:
                    connection, _peer = server.accept()
                except socket.timeout:
                    continue
                with lock:
                    connections.add(connection)
                threading.Thread(target=handle, args=(connection,), daemon=True).start()
        finally:
            stopped.set()
            with lock:
                for connection in connections:
                    connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", action="store_true")
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--listen-port", type=int, default=TCP_SERVER_PORT)
    parser.add_argument("--mode", choices=("icmp", "tcp", "new-flows", "probe"), default="tcp")
    parser.add_argument("--dst")
    parser.add_argument("--port", type=int, default=TCP_SERVER_PORT)
    parser.add_argument("--rate", type=float, default=2)
    parser.add_argument("--duration", type=float, default=5)
    parser.add_argument("--payload-size", type=int, default=64)
    parser.add_argument("--connect-timeout", type=float, default=0.25)
    parser.add_argument("--result-file")
    parser.add_argument("--start-file")
    parser.add_argument("--run-id", default=RUN_ID)
    args = parser.parse_args()
    try:
        for value in (args.rate, args.duration, args.connect_timeout):
            finite_positive(value)
        if not 1 <= args.port <= 65535 or not 1 <= args.listen_port <= 65535:
            raise ValueError("TCP ports must be in 1..65535")
        if not 1 <= args.payload_size <= 65536:
            raise ValueError("Payload size must be in 1..65536")
        ipaddress.IPv4Address(args.bind)
        if not args.server:
            ipaddress.IPv4Address(args.dst)
    except (ValueError, TypeError) as exc:
        parser.error(str(exc))
    if args.server:
        run_server(args.bind, args.listen_port)
        return
    signal.signal(signal.SIGTERM, lambda *_args: STOP.set())
    signal.signal(signal.SIGINT, lambda *_args: STOP.set())
    if args.mode == "icmp":
        result = run_icmp(args.dst, args.rate, args.duration)
    elif args.mode == "probe":
        result = tcp_probe(args.dst, args.port, args.connect_timeout)
    else:
        result = run_tcp(args.dst, args.port, args.rate, args.duration, args.payload_size,
                         args.connect_timeout, args.mode == "new-flows", args.start_file, args.run_id)
    result.update({"run_id": args.run_id, "finished": timestamp()})
    if args.result_file:
        write_json(args.result_file, result)
    print(result, flush=True)
    raise SystemExit(result["return_code"])


if __name__ == "__main__":
    main()
