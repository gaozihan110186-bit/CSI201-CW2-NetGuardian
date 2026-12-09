#!/usr/bin/env python3
"""OpenFlow monitoring with identified polling rounds and offline SVG plotting."""
import argparse
import html
import os
import time
from pathlib import Path

from common import append_csv, read_csv, timestamp, write_json
from config import (EXPECTED_DPIDS, EXPECTED_SWITCH_PORTS, MONITOR_INTERVAL_SECONDS, STATS_TIMEOUT_SECONDS,
                    OUTPUT_DIR, RUN_ID)

FLOW_FIELDS = ["run_id", "poll_id", "request_monotonic", "reply_monotonic",
               "timestamp_epoch", "timestamp_iso", "switch_id", "packet_count",
               "byte_count", "average_flow_duration_sec", "active_flows"]
PORT_FIELDS = ["run_id", "poll_id", "reply_monotonic", "switch_id", "port_no",
               "timestamp_epoch", "timestamp_iso", "rx_packets", "tx_packets",
               "rx_bytes", "tx_bytes", "rx_dropped", "tx_dropped",
               "duration_sec", "duration_nsec", "sample_status", "elapsed_seconds",
               "rx_bytes_delta", "tx_bytes_delta"]
ROUND_FIELDS = ["run_id", "poll_id", "request_monotonic", "completed_monotonic",
                "timestamp_epoch", "timestamp_iso", "expected_switches",
                "flow_switches", "port_switches", "complete", "reason",
                "active_flows", "traffic_bytes", "traffic_valid"]

# Only import Ryu when running the live monitor; plotting uses the standard library.

if __name__ != "__main__":
    from ryu.base import app_manager
    from ryu.controller import event, ofp_event
    from ryu.controller.handler import MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
    from ryu.lib import hub
    from ryu.ofproto import ofproto_v1_3
    from netguardian_events import EventFlowSnapshot

    class EventMonitorTick(event.EventBase):
        pass

    class MonitoringApp(app_manager.RyuApp):
        OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
        _EVENTS = [EventFlowSnapshot]

        def __init__(self, *args, **kwargs):
            super(MonitoringApp, self).__init__(*args, **kwargs)
            self.datapaths = {}
            self.current = None
            self.sequence = 0
            self.previous_ports = {}
            self.output = Path(OUTPUT_DIR)
            self.output.mkdir(parents=True, exist_ok=True)
            settings = {"run_id": RUN_ID, "monitor_interval": MONITOR_INTERVAL_SECONDS,
                        "stats_timeout": STATS_TIMEOUT_SECONDS,
                        "expected_dpids": list(EXPECTED_DPIDS)}
            metadata = self.output / "monitor_settings.json"
            if metadata.exists():
                raise RuntimeError("Choose a fresh output directory for every controller session")
            write_json(metadata, settings)
            append_csv(self.output / "flow_stats.csv", FLOW_FIELDS, [])
            append_csv(self.output / "port_stats.csv", PORT_FIELDS, [])
            append_csv(self.output / "monitor_rounds.csv", ROUND_FIELDS, [])
            self.worker = hub.spawn(self._monitor_loop)
            self.logger.info("Monitoring ready run=%s event_class=%s.%s",
                             RUN_ID, EventFlowSnapshot.__module__, EventFlowSnapshot.__name__)

        @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
        def state_change_handler(self, ev):
            dpid = ev.datapath.id
            if dpid not in EXPECTED_DPIDS:
                return
            if ev.state == MAIN_DISPATCHER:
                if self.datapaths.get(dpid) is not ev.datapath:
                    self._invalidate_switch(dpid)
                self.datapaths[dpid] = ev.datapath
            elif self.datapaths.get(dpid) is ev.datapath:
                self.datapaths.pop(dpid, None)
                self._invalidate_switch(dpid)

        def _invalidate_switch(self, dpid):
            self.previous_ports = {key: value for key, value in self.previous_ports.items()
                                   if key[0] != dpid}
            if self.current is not None:
                self._finish_round("switch session changed")

        def _monitor_loop(self):
            while True:
                self.send_event(self.name, EventMonitorTick())
                hub.sleep(0.05)

        @set_ev_cls(EventMonitorTick)
        def tick_handler(self, _ev):
            # Handle polling and statistics replies in the Ryu event queue.
            now = time.monotonic()
            if self.current is not None and now >= self.current["deadline"]:
                self._finish_round("missing or incomplete response")
            if self.current is None:
                self._start_round()

        def _start_round(self):
            # Respect the configured polling interval.
            now = time.monotonic()
            if hasattr(self, "next_poll") and now < self.next_poll:
                return
            self.sequence += 1
            self.next_poll = now + MONITOR_INTERVAL_SECONDS
            self.current = {"id": self.sequence, "start": now,
                            "deadline": now + STATS_TIMEOUT_SECONDS,
                            "pending": {}, "flows": {}, "ports": {}, "reason": ""}
            for dpid, datapath in list(self.datapaths.items()):
                parser = datapath.ofproto_parser
                requests = [("flow", parser.OFPFlowStatsRequest(datapath)),
                            ("port", parser.OFPPortStatsRequest(datapath, 0, datapath.ofproto.OFPP_ANY))]
                for kind, message in requests:
                    datapath.set_xid(message)
                    key = (dpid, message.xid)
                    self.current["pending"][key] = {"kind": kind, "parts": [], "datapath": datapath,
                                                    "requested_at": time.monotonic()}
                    if not datapath.send_msg(message):
                        self.current["reason"] = "statistics send failed"
            # An absent switch leaves the round incomplete.

        @set_ev_cls(ofp_event.EventOFPErrorMsg, MAIN_DISPATCHER)
        def error_handler(self, ev):
            if self.current is None:
                return
            pending = self.current["pending"].get((ev.msg.datapath.id, ev.msg.xid))
            if pending is not None and pending["datapath"] is ev.msg.datapath:
                self.current["reason"] = "statistics request rejected"

        @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
        def flow_stats_reply_handler(self, ev):
            self._receive(ev.msg, "flow")

        @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
        def port_stats_reply_handler(self, ev):
            self._receive(ev.msg, "port")

        def _receive(self, msg, kind):
            current = self.current
            if current is None:
                return
            now = time.monotonic()
            key = (msg.datapath.id, msg.xid)
            pending = current["pending"].get(key)
            if (pending is None or pending["kind"] != kind or
                    pending["datapath"] is not msg.datapath or now > current["deadline"]):
                return
            pending["parts"].extend(msg.body)
            if msg.flags & msg.datapath.ofproto.OFPMPF_REPLY_MORE:
                return
            current["pending"].pop(key)
            dpid = msg.datapath.id
            stats = pending["parts"]
            if kind == "flow":
                # A rule is identified by its table, priority and match fields.
                unique = {}
                for item in stats:
                    if item.priority == 0:
                        continue
                    identity = (item.table_id, item.priority, frozenset(item.match.items()))
                    previous = unique.get(identity)
                    if previous is not None:
                        if (previous.cookie, previous.packet_count, previous.byte_count) != (
                                item.cookie, item.packet_count, item.byte_count):
                            current["reason"] = "inconsistent duplicate flow statistics"
                        continue
                    unique[identity] = item
                stats = list(unique.values())
                current["flows"][dpid] = self._record_flows(dpid, stats, now)
                if not current["reason"]:
                    self.send_event_to_observers(EventFlowSnapshot(
                        current["id"], msg.datapath, stats, pending["requested_at"], now))
                if dpid == 3 and (current["id"] == 1 or current["id"] % 5 == 0):
                    self.logger.info("IDS snapshot published switch=%s poll=%s entries=%s",
                                     dpid, current["id"], len(stats))
            else:
                current["ports"][dpid] = self._record_ports(dpid, stats, now)
            expected = set(EXPECTED_DPIDS)
            if set(current["flows"]) == expected and set(current["ports"]) == expected:
                self._finish_round(current["reason"])

        @staticmethod
        def _counter(value):
            # All bits set means this OpenFlow counter is unavailable.
            return "" if value < 0 or value >= (1 << 64) - 1 else value

        def _record_flows(self, dpid, stats, now):
            active = [item for item in stats if item.priority > 0]
            stamp = timestamp()
            packets = [self._counter(item.packet_count) for item in active]
            byte_counts = [self._counter(item.byte_count) for item in active]
            row = {"run_id": RUN_ID, "poll_id": self.current["id"],
                   "request_monotonic": self.current["start"], "reply_monotonic": now,
                   "timestamp_epoch": stamp["epoch"], "timestamp_iso": stamp["iso"],
                   "switch_id": dpid, "packet_count": sum(packets) if "" not in packets else "",
                   "byte_count": sum(byte_counts) if "" not in byte_counts else "",
                   "average_flow_duration_sec": sum(item.duration_sec + item.duration_nsec / 1e9
                                                     for item in active) / len(active) if active else 0,
                   "active_flows": len(active)}
            append_csv(self.output / "flow_stats.csv", FLOW_FIELDS, [row])
            return len(active)

        def _record_ports(self, dpid, stats, now):
            rows = []
            volume = 0
            expected_ports = EXPECTED_SWITCH_PORTS[dpid]
            seen_ports = set()
            valid = True
            stamp = timestamp()
            for item in stats:
                if item.port_no >= self.datapaths[dpid].ofproto.OFPP_MAX:
                    continue
                if item.port_no in seen_ports or item.port_no not in expected_ports:
                    valid = False
                    continue
                seen_ports.add(item.port_no)
                key = (dpid, item.port_no)
                rx = self._counter(item.rx_bytes)
                tx = self._counter(item.tx_bytes)
                duration = item.duration_sec + item.duration_nsec / 1e9
                old = self.previous_ports.get(key)
                status = "first observation"
                elapsed = rx_delta = tx_delta = ""
                if "" in (rx, tx):
                    status = "unsupported counter"
                elif old is not None:
                    old_poll, old_time, old_rx, old_tx, old_duration = old
                    if duration < old_duration or rx < old_rx or tx < old_tx:
                        status = "counter reset"
                    elif old_poll != self.current["id"] - 1:
                        status = "missing sample"
                    else:
                        elapsed = now - old_time
                        rx_delta, tx_delta = rx - old_rx, tx - old_tx
                        status = "valid"
                        volume += rx_delta + tx_delta
                if status != "valid":
                    valid = False
                if "" not in (rx, tx):
                    self.previous_ports[key] = (self.current["id"], now, rx, tx, duration)
                else:
                    self.previous_ports.pop(key, None)
                rows.append({"run_id": RUN_ID, "poll_id": self.current["id"],
                             "reply_monotonic": now, "switch_id": dpid, "port_no": item.port_no,
                             "timestamp_epoch": stamp["epoch"], "timestamp_iso": stamp["iso"],
                             "rx_packets": self._counter(item.rx_packets),
                             "tx_packets": self._counter(item.tx_packets), "rx_bytes": rx, "tx_bytes": tx,
                             "rx_dropped": self._counter(item.rx_dropped),
                             "tx_dropped": self._counter(item.tx_dropped),
                             "duration_sec": item.duration_sec, "duration_nsec": item.duration_nsec,
                             "sample_status": status, "elapsed_seconds": elapsed,
                             "rx_bytes_delta": rx_delta, "tx_bytes_delta": tx_delta})
            append_csv(self.output / "port_stats.csv", PORT_FIELDS, rows)
            missing_ports = expected_ports - seen_ports
            if missing_ports:
                self.logger.warning("Switch %s poll %s missing physical ports: %s",
                                    dpid, self.current["id"], sorted(missing_ports))
                for port in missing_ports:
                    self.previous_ports.pop((dpid, port), None)
            return volume, valid and not missing_ports

        def _finish_round(self, reason):
            current = self.current
            self.current = None
            expected = set(EXPECTED_DPIDS)
            complete = (set(current["flows"]) == expected and set(current["ports"]) == expected
                        and not reason)
            traffic_valid = (complete and getattr(self, "last_complete_round", None) == current["id"] - 1
                             and all(value[1] for value in current["ports"].values()))
            self.last_complete_round = current["id"] if complete else None
            stamp = timestamp()
            row = {"run_id": RUN_ID, "poll_id": current["id"],
                   "request_monotonic": current["start"], "completed_monotonic": stamp["monotonic"],
                   "timestamp_epoch": stamp["epoch"], "timestamp_iso": stamp["iso"],
                   "expected_switches": "1;2;3", "flow_switches": ";".join(map(str, sorted(current["flows"]))),
                   "port_switches": ";".join(map(str, sorted(current["ports"]))),
                   "complete": int(complete), "reason": reason,
                   "active_flows": sum(current["flows"].values()) if complete else "",
                   "traffic_bytes": sum(value[0] for value in current["ports"].values()) if traffic_valid else "",
                   "traffic_valid": int(traffic_valid)}
            append_csv(self.output / "monitor_rounds.csv", ROUND_FIELDS, [row])

        def close(self):
            hub.kill(self.worker)
            if self.current is not None:
                self._finish_round("monitor stopped")
            super(MonitoringApp, self).close()


def _write_svg_line_chart(path, title, x_label, y_label, x_values, y_values):
    """Write a simple labelled SVG chart using only the Python standard library."""
    width, height = 960, 600
    left, right, top, bottom = 100, 40, 70, 100
    plot_width = width - left - right
    plot_height = height - top - bottom
    x_min = min(x_values)
    x_max = max(x_values)
    y_min = min(0, min(value for value in y_values if value is not None))
    y_max = max(value for value in y_values if value is not None)
    if x_max == x_min:
        x_max = x_min + 1
    if y_max == y_min:
        y_max = y_min + 1

    def px(value):
        return left + (value - x_min) / (x_max - x_min) * plot_width

    def py(value):
        return top + plot_height - (value - y_min) / (y_max - y_min) * plot_height

    segments = []
    points = []
    for x, y in zip(x_values, y_values):
        if y is None:
            if points:
                segments.append(" ".join(points))
                points = []
        else:
            points.append(f"{px(x):.2f},{py(y):.2f}")
    if points:
        segments.append(" ".join(points))
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        f'<text x="{width / 2:.1f}" y="36" text-anchor="middle" font-family="Arial,sans-serif" font-size="24" font-weight="bold">{html.escape(title)}</text>',
    ]

    # Grid and y-axis labels.
    tick_count = 5
    for index in range(tick_count + 1):
        fraction = index / tick_count
        y_value = y_min + (y_max - y_min) * fraction
        y_coord = py(y_value)
        parts.append(
            f'<line x1="{left}" y1="{y_coord:.2f}" x2="{width-right}" y2="{y_coord:.2f}" stroke="#d8dee8" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{left-14}" y="{y_coord+5:.2f}" text-anchor="end" font-family="Arial,sans-serif" font-size="14">{y_value:.2f}</text>'
        )

    parts.extend([
        f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top+plot_height}" stroke="#222" stroke-width="2"/>',
        f'<line x1="{left}" y1="{top+plot_height}" x2="{width-right}" y2="{top+plot_height}" stroke="#222" stroke-width="2"/>',

    ])
    for segment in segments:
        parts.append(f'<polyline points="{segment}" fill="none" stroke="#1769aa" stroke-width="3"/>')
    for x, y in zip(x_values, y_values):
        if y is None:
            continue
        parts.append(
            f'<circle cx="{px(x):.2f}" cy="{py(y):.2f}" r="5" fill="#1769aa"/>'
        )

    # Show up to six time labels on the x-axis.
    label_indices = sorted(set(round(i * (len(x_values) - 1) / min(5, len(x_values) - 1))
                               for i in range(min(5, len(x_values) - 1) + 1))) if len(x_values) > 1 else [0]
    for index in label_indices:
        x_coord = px(x_values[index])
        parts.append(
            f'<text x="{x_coord:.2f}" y="{top+plot_height+28}" text-anchor="middle" font-family="Arial,sans-serif" font-size="13">{x_values[index]:.2f}</text>'
        )

    parts.extend([
        f'<text x="{left + plot_width/2:.2f}" y="{height-28}" text-anchor="middle" font-family="Arial,sans-serif" font-size="17">{html.escape(x_label)}</text>',
        f'<text x="26" y="{top + plot_height/2:.2f}" text-anchor="middle" transform="rotate(-90 26 {top + plot_height/2:.2f})" font-family="Arial,sans-serif" font-size="17">{html.escape(y_label)}</text>',
        '</svg>',
    ])
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(parts))


def generate_graphs(input_dir):
    """Plot complete measured rounds. Blank observations break the polylines."""
    import json
    folder = Path(input_dir)
    settings = json.loads((folder / "monitor_settings.json").read_text())
    rows = read_csv(folder / "monitor_rounds.csv")
    if not rows:
        raise ValueError("No measured monitoring rounds available")
    origin = float(rows[0]["request_monotonic"])
    charts = [("active_flows", "Active OpenFlow Flows Over Time",
               "Active non-table-miss entries, sum of s1-s3", "active_flows_over_time.svg"),
              ("traffic_bytes", "Traffic Volume Over Time",
               "Switch-port RX+TX bytes per measured poll span", "traffic_volume_over_time.svg")]
    for field, title, label, name in charts:
        x_values = [float(row["request_monotonic"]) - origin for row in rows]
        y_values = [float(row[field]) if row["complete"] == "1" and row[field] else None for row in rows]
        if not any(value is not None for value in y_values):
            raise ValueError(f"No valid measured observations for {field}")
        _write_svg_line_chart(str(folder / name), title, "Elapsed monotonic seconds", label, x_values, y_values)
    print("Graphs written from measured rounds; interval setting", settings["monitor_interval"])

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plot", action="store_true")
    parser.add_argument("--input-dir", default=OUTPUT_DIR)
    args = parser.parse_args()
    if args.plot:
        generate_graphs(args.input_dir)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
