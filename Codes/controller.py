#!/usr/bin/env python3
"""MAC learning, IPv4 access control, TCP flow detection and temporary blocking."""
import time
import uuid
from collections import defaultdict
from pathlib import Path

from ryu.base import app_manager
from ryu.controller import event, ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib import hub
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp, ether_types

from common import append_csv, timestamp
from config import (FORWARD_IDLE_TIMEOUT, FORWARD_PRIORITY, GUEST_HOST_IP, HOSTS,
                    MITIGATION_DROP_PRIORITY, MITIGATION_SECONDS, NEW_FLOW_RATE_THRESHOLD,
                    OUTPUT_DIR, POLICY_DROP_PRIORITY, PROTECTED_SERVER_IP, SECURITY_TEST_HOST_IP,
                    TABLE_MISS_PRIORITY, DETECTION_WINDOW_SECONDS, CONFIRMATION_GRACE_SECONDS,
                    INSTALL_TIMEOUT_SECONDS, RUN_ID, POLICY_COOKIE,
                    MONITOR_INTERVAL_SECONDS, STATS_TIMEOUT_SECONDS, SECURITY_EVIDENCE_ERROR)
from netguardian_events import EventFlowSnapshot

SECURITY_FIELDS = ["run_id", "event_id", "event_type", "timestamp_epoch", "timestamp_iso",
                   "monotonic", "detection_monotonic", "source_ip", "destination_ip",
                   "source_host", "observed_new_flows", "flow_rate_per_second",
                   "threshold_per_second", "window_id", "cookie", "mitigation_seconds",
                   "mitigation_response_ms", "reason"]
IDS_FIELDS = ["run_id", "window_id", "start_monotonic", "end_monotonic",
              "confirmed", "unconfirmed", "new_flows_per_second", "reason"]


class EventMaintenance(event.EventBase):
    pass


class PolicyLearningSwitch(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(PolicyLearningSwitch, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        self.origin = time.monotonic()
        self.candidates = {}
        self.seen_syns = set()
        self.snapshot_events_received = 0
        self.last_snapshot_monotonic = None
        self._last_snapshot_warning = 0.0
        self.windows = defaultdict(lambda: {"confirmed": 0, "unconfirmed": 0, "flows": set()})
        self.mitigation = None
        self.output = Path(OUTPUT_DIR)
        self.output.mkdir(parents=True, exist_ok=True)
        append_csv(self.output / "security_events.csv", SECURITY_FIELDS, [])
        append_csv(self.output / "ids_windows.csv", IDS_FIELDS, [])
        self.worker = hub.spawn(self._maintenance_loop)
        self.logger.info("NetGuardian ready run=%s threshold=%s window=%s event_class=%s.%s",
                         RUN_ID, NEW_FLOW_RATE_THRESHOLD, DETECTION_WINDOW_SECONDS,
                         EventFlowSnapshot.__module__, EventFlowSnapshot.__name__)

    def _maintenance_loop(self):
        while True:
            self.send_event(self.name, EventMaintenance())
            hub.sleep(0.1)

    def _security_event(self, kind, reason="", response=""):
        state = self.mitigation
        stamp = timestamp()
        if kind == "MITIGATION_CONFIRMED":
            response = (stamp["monotonic"] - state["detected"]) * 1000
        row = {
            "run_id": RUN_ID, "event_id": state["id"], "event_type": kind,
            "timestamp_epoch": stamp["epoch"], "timestamp_iso": stamp["iso"],
            "monotonic": stamp["monotonic"], "detection_monotonic": state["detected"],
            "source_ip": SECURITY_TEST_HOST_IP, "destination_ip": PROTECTED_SERVER_IP,
            "source_host": "h8", "observed_new_flows": state["count"],
            "flow_rate_per_second": state["count"] / DETECTION_WINDOW_SECONDS,
            "threshold_per_second": NEW_FLOW_RATE_THRESHOLD, "window_id": state["window"],
            "cookie": state["cookie"], "mitigation_seconds": MITIGATION_SECONDS,
            "mitigation_response_ms": response, "reason": reason}
        try:
            append_csv(self.output / "security_events.csv", SECURITY_FIELDS, [row])
        except (OSError, ValueError) as exc:
            try:
                (self.output / SECURITY_EVIDENCE_ERROR).touch()
            except OSError as marker_error:
                self.logger.error("Could not mark security evidence incomplete: %s", marker_error)
            self.logger.error("Security evidence incomplete for %s: %s", kind, exc)
        self.logger.info("Security event %s event=%s %s", kind, state["id"], reason)

    def add_flow(
        self, datapath, priority, match, actions=None, idle_timeout=0,
        hard_timeout=0, cookie=0,
    ):
        """Build a FlowMod. Callers retain its XID when acknowledgement is needed."""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        if actions:
            instructions = [
                parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)
            ]
        else:
            instructions = []

        mod = parser.OFPFlowMod(
            datapath=datapath,
            cookie=cookie,
            priority=priority,
            match=match,
            instructions=instructions,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
        )
        mod.flags = ofproto.OFPFF_SEND_FLOW_REM if priority == MITIGATION_DROP_PRIORITY else 0
        return mod


    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        self.datapaths[datapath.id] = datapath
        self.mac_to_port[datapath.id] = {}
        parser, ofproto = datapath.ofproto_parser, datapath.ofproto
        message = self.add_flow(datapath, TABLE_MISS_PRIORITY, parser.OFPMatch(),
                                [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)])
        datapath.send_msg(message)
        policy = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                 ipv4_src=GUEST_HOST_IP, ipv4_dst=PROTECTED_SERVER_IP)
        datapath.send_msg(self.add_flow(datapath, POLICY_DROP_PRIORITY, policy,
                                       actions=[], cookie=POLICY_COOKIE))
        self.logger.info("Switch %s: permanent table-miss and scoped Guest policy", datapath.id)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def state_change_handler(self, ev):
        dpid = ev.datapath.id
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dpid] = ev.datapath
            self.mac_to_port.setdefault(dpid, {})
        elif self.datapaths.get(dpid) is ev.datapath:
            self.datapaths.pop(dpid, None)
            self.mac_to_port.pop(dpid, None)
            if dpid == HOSTS["h8"]["dpid"]:
                for candidate in self.candidates.values():
                    self.windows[candidate["window"]]["unconfirmed"] += 1
                self.candidates.clear()
                # Keep SYN identities across reconnects to avoid duplicate counts.

                if self.mitigation:
                    self._fail_mitigation("source-edge switch disconnected")

    def _tcp_flow_candidate(self, datapath, match, header):
        key = (datapath, frozenset(match.items()))
        seen = time.monotonic()
        candidate = self.candidates.get(key)
        if candidate is not None and seen > candidate["deadline"]:
            self.windows[candidate["window"]]["unconfirmed"] += 1
            self.candidates.pop(key)
            candidate = None
        if candidate is not None or not header.bits & tcp.TCP_SYN or header.bits & tcp.TCP_ACK:
            return candidate
        five_tuple = (SECURITY_TEST_HOST_IP, PROTECTED_SERVER_IP,
                      header.src_port, header.dst_port, 6)
        identity = (five_tuple, header.seq)
        if identity in self.seen_syns:
            return None
        self.seen_syns.add(identity)
        # Use the first SYN timestamp to select the detection window.
        window = max(0, int((seen - self.origin) / DETECTION_WINDOW_SECONDS))
        end = self.origin + (window + 1) * DETECTION_WINDOW_SECONDS
        self.windows[window]
        candidate = {"flow": five_tuple, "window": window, "seen": seen,
                     "deadline": end + CONFIRMATION_GRACE_SECONDS, "cookie": None}
        self.candidates[key] = candidate
        return candidate

    @set_ev_cls(EventFlowSnapshot)
    def flow_stats_for_ids_handler(self, ev):
        if (ev.dpid != HOSTS["h8"]["dpid"]
                or self.datapaths.get(ev.dpid) is not ev.datapath):
            return
        self.snapshot_events_received += 1
        self.last_snapshot_monotonic = time.monotonic()
        if self.snapshot_events_received == 1 or self.snapshot_events_received % 5 == 0:
            self.logger.info(
                "IDS snapshot received switch=%s poll=%s entries=%s pending_candidates=%s",
                ev.dpid, ev.poll_id, len(ev.stats), len(self.candidates),
            )
        active = {(item.cookie, frozenset(item.match.items())) for item in ev.stats
                  if item.table_id == 0 and item.priority == FORWARD_PRIORITY
                  and item.match.get("ip_proto") == 6 and item.cookie}
        for key, candidate in list(self.candidates.items()):
            datapath, match = key
            if (datapath is not ev.datapath or candidate["cookie"] is None
                    or ev.requested_at < candidate["sent"]
                    or (candidate["cookie"], match) not in active
                    or ev.observed_at > candidate["deadline"]
                    or time.monotonic() > candidate["deadline"]):
                continue
            self.candidates.pop(key)
            window = self.windows[candidate["window"]]
            window["flows"].add(candidate["flow"])
            window["confirmed"] = len(window["flows"])
            if (window["confirmed"] / DETECTION_WINDOW_SECONDS > NEW_FLOW_RATE_THRESHOLD
                    and not self._mitigation_active()):
                self._start_mitigation(candidate["window"], window["confirmed"])

    @set_ev_cls(EventMaintenance)
    def maintenance_handler(self, _ev):
        now = time.monotonic()
        # Warn if SYN candidates have no recent flow statistics.
        if (self.candidates and
                (self.last_snapshot_monotonic is None or
                 now - self.last_snapshot_monotonic > CONFIRMATION_GRACE_SECONDS) and
                now - min(item["seen"] for item in self.candidates.values()) >
                MONITOR_INTERVAL_SECONDS + STATS_TIMEOUT_SECONDS and
                now - self._last_snapshot_warning >= 5):
            self.logger.warning(
                "IDS received %s TCP SYN candidates but no recent EventFlowSnapshot; "
                "check MonitoringApp/PolicyLearningSwitch event delivery and statistics XIDs",
                len(self.candidates),
            )
            self._last_snapshot_warning = now
        for identity, candidate in list(self.candidates.items()):
            if now > candidate["deadline"]:
                self.windows[candidate["window"]]["unconfirmed"] += 1
                self.candidates.pop(identity)
        for number, counts in list(self.windows.items()):
            start = self.origin + number * DETECTION_WINDOW_SECONDS
            end = start + DETECTION_WINDOW_SECONDS
            if now <= end + CONFIRMATION_GRACE_SECONDS:
                continue
            append_csv(self.output / "ids_windows.csv", IDS_FIELDS, [{
                "run_id": RUN_ID, "window_id": number, "start_monotonic": start,
                "end_monotonic": end, "confirmed": counts["confirmed"],
                "unconfirmed": counts["unconfirmed"],
                "new_flows_per_second": counts["confirmed"] / DETECTION_WINDOW_SECONDS,
                "reason": "confirmation missing" if counts["unconfirmed"] else "complete"}])
            self.windows.pop(number)
        if self.mitigation:
            state = self.mitigation
            if state["status"] in ("requested", "verifying") and now > state["deadline"]:
                self._fail_mitigation("installation acknowledgement/readback timeout")
            elif now >= state["expires"]:
                self._security_event("MITIGATION_EXPIRED", "finite guard deadline reached")
                self.mitigation = None

    def _mitigation_active(self):
        return self.mitigation is not None and time.monotonic() < self.mitigation["expires"]

    def _start_mitigation(self, window, count):
        now = time.monotonic()
        self.mitigation = {"id": uuid.uuid4().hex, "cookie": uuid.uuid4().int & ((1 << 64) - 1),
                           "window": window, "count": count, "detected": now,
                           "deadline": now + INSTALL_TIMEOUT_SECONDS,
                           "expires": now + MITIGATION_SECONDS, "status": "requested",
                           "parts": []}
        self._security_event("MITIGATION_REQUESTED")
        self.logger.warning("SECURITY ALERT source=%s rate=%.3f threshold=%.3f run=%s",
                            SECURITY_TEST_HOST_IP, count / DETECTION_WINDOW_SECONDS,
                            NEW_FLOW_RATE_THRESHOLD, RUN_ID)
        datapath = self.datapaths.get(HOSTS["h8"]["dpid"])
        if datapath is None:
            self._fail_mitigation("source-edge datapath absent")
            return
        state = self.mitigation
        state["datapath"] = datapath
        parser = datapath.ofproto_parser
        match = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                ipv4_src=SECURITY_TEST_HOST_IP, ipv4_dst=PROTECTED_SERVER_IP, ip_proto=6)
        message = self.add_flow(datapath, MITIGATION_DROP_PRIORITY, match, [],
                                hard_timeout=MITIGATION_SECONDS, cookie=state["cookie"])
        barrier = parser.OFPBarrierRequest(datapath)
        datapath.set_xid(message)
        datapath.set_xid(barrier)
        state.update({"flow_xid": message.xid, "barrier_xid": barrier.xid})
        if not datapath.send_msg(message) or not datapath.send_msg(barrier):
            self._fail_mitigation("FlowMod/barrier send failed")

    def _fail_mitigation(self, reason):
        state = self.mitigation
        if state is None:
            return
        try:
            self._security_event("MITIGATION_FAILED", reason)
        finally:
            self.mitigation = None
            datapath = state.get("datapath")
            if datapath is not None:
                try:
                    parser, ofproto = datapath.ofproto_parser, datapath.ofproto
                    delete = parser.OFPFlowMod(datapath=datapath, cookie=state["cookie"],
                               cookie_mask=(1 << 64) - 1, command=ofproto.OFPFC_DELETE,
                               out_port=ofproto.OFPP_ANY, out_group=ofproto.OFPG_ANY,
                               match=parser.OFPMatch())
                    if not datapath.send_msg(delete):
                        self.logger.error("Failed-cookie cleanup could not be queued")
                except Exception as exc:
                    self.logger.error("Failed-cookie cleanup could not be sent: %s", exc)

    @set_ev_cls(ofp_event.EventOFPErrorMsg, MAIN_DISPATCHER)
    def error_handler(self, ev):
        state = self.mitigation
        if (state and state.get("datapath") is ev.msg.datapath and
                ev.msg.xid in (state.get("flow_xid"), state.get("barrier_xid"), state.get("verify_xid"))):
            self._fail_mitigation(f"OpenFlow error type={ev.msg.type} code={ev.msg.code}")
        else:
            self.logger.error("OpenFlow error switch=%s xid=%s type=%s code=%s",
                              ev.msg.datapath.id, ev.msg.xid, ev.msg.type, ev.msg.code)

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def barrier_reply_handler(self, ev):
        state = self.mitigation
        if (not state or state.get("datapath") is not ev.msg.datapath
                or ev.msg.xid != state.get("barrier_xid") or state["status"] != "requested"):
            return
        state["status"] = "verifying"
        self._security_event("BARRIER_RECEIVED", "requesting exact-cookie rule readback")
        datapath = ev.msg.datapath
        request = datapath.ofproto_parser.OFPFlowStatsRequest(
            datapath, cookie=state["cookie"], cookie_mask=(1 << 64) - 1)
        datapath.set_xid(request)
        state["verify_xid"] = request.xid
        if not datapath.send_msg(request):
            self._fail_mitigation("verification request send failed")

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def verification_reply_handler(self, ev):
        state = self.mitigation
        if (not state or state.get("datapath") is not ev.msg.datapath
                or ev.msg.xid != state.get("verify_xid") or state["status"] != "verifying"):
            return
        state["parts"].extend(ev.msg.body)
        if ev.msg.flags & ev.msg.datapath.ofproto.OFPMPF_REPLY_MORE:
            return
        expected = {"eth_type": ether_types.ETH_TYPE_IP, "ipv4_src": SECURITY_TEST_HOST_IP,
                    "ipv4_dst": PROTECTED_SERVER_IP, "ip_proto": 6}
        valid = [item for item in state["parts"]
                 if item.table_id == 0 and item.cookie == state["cookie"]
                 and item.priority == MITIGATION_DROP_PRIORITY
                 and dict(item.match.items()) == expected and not item.instructions
                 and item.hard_timeout == MITIGATION_SECONDS and item.idle_timeout == 0]
        if len(valid) != 1 or time.monotonic() > state["deadline"]:
            self._fail_mitigation("DROP readback absent, inconsistent or late")
            return
        state["status"] = "confirmed"
        self._security_event("MITIGATION_CONFIRMED", "barrier followed by exact DROP readback",
                             (time.monotonic() - state["detected"]) * 1000)

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def flow_removed_handler(self, ev):
        if (self.mitigation and ev.msg.datapath is self.mitigation.get("datapath")
                and ev.msg.cookie == self.mitigation["cookie"]):
            self._security_event("MITIGATION_EXPIRED", "switch FlowRemoved received")
            self.mitigation = None

    def close(self):
        hub.kill(self.worker)
        super(PolicyLearningSwitch, self).close()

    def _build_forward_match(self, parser, in_port, eth, ip_pkt, tcp_pkt, udp_pkt):
        fields = {
            "in_port": in_port,
            "eth_src": eth.src,
            "eth_dst": eth.dst,
            "eth_type": eth.ethertype,
        }
        if ip_pkt is not None:
            fields.update({
                "ipv4_src": ip_pkt.src,
                "ipv4_dst": ip_pkt.dst,
                "ip_proto": ip_pkt.proto,
            })
            if tcp_pkt is not None:
                fields["tcp_src"] = tcp_pkt.src_port
                fields["tcp_dst"] = tcp_pkt.dst_port
            elif udp_pkt is not None:
                fields["udp_src"] = udp_pkt.src_port
                fields["udp_dst"] = udp_pkt.dst_port
        return parser.OFPMatch(**fields)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        dpid = datapath.id
        in_port = msg.match["in_port"]
        self.mac_to_port.setdefault(dpid, {})

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        src_mac, dst_mac = eth.src, eth.dst
        # Learn the source MAC and ingress port separately for each switch.
        if self.mac_to_port[dpid].get(src_mac) != in_port:
            self.logger.info("MAC learned switch=%s src=%s port=%s", dpid, src_mac, in_port)
        self.mac_to_port[dpid][src_mac] = in_port

        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        udp_pkt = pkt.get_protocol(udp.udp)

        if ip_pkt is not None:
            self.logger.debug("IPv4 packet: %s -> %s", ip_pkt.src, ip_pkt.dst)

            # Check the guest policy before forwarding a Packet-In.
            if ip_pkt.src == GUEST_HOST_IP and ip_pkt.dst == PROTECTED_SERVER_IP:
                self.logger.info("POLICY DROP: Guest %s -> protected server %s", ip_pkt.src, ip_pkt.dst)
                return

            if (tcp_pkt is not None and ip_pkt.src == SECURITY_TEST_HOST_IP
                    and ip_pkt.dst == PROTECTED_SERVER_IP and self._mitigation_active()):
                return

        if dst_mac in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst_mac]
            if out_port == in_port:
                return
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        # Track the initial SYN even if the destination MAC is still unknown.
        track = (tcp_pkt is not None and ip_pkt is not None
                 and ip_pkt.src == SECURITY_TEST_HOST_IP and ip_pkt.dst == PROTECTED_SERVER_IP
                 and dpid == HOSTS["h8"]["dpid"] and self.datapaths.get(dpid) is datapath
                 and msg.table_id == 0 and msg.cookie == 0)
        candidate = None
        if track or out_port != ofproto.OFPP_FLOOD:
            match = self._build_forward_match(parser, in_port, eth, ip_pkt, tcp_pkt, udp_pkt)
            if track:
                candidate = self._tcp_flow_candidate(datapath, match, tcp_pkt)

        # Keep a queued rule's cookie until statistics can confirm it.
        if out_port != ofproto.OFPP_FLOOD and (candidate is None or candidate["cookie"] is None):
            cookie = 0 if candidate is None else uuid.uuid4().int & ((1 << 64) - 1)
            message = self.add_flow(
                datapath, FORWARD_PRIORITY, match, actions,
                idle_timeout=FORWARD_IDLE_TIMEOUT, hard_timeout=0, cookie=cookie,
            )
            if datapath.send_msg(message) and candidate is not None:
                candidate.update(cookie=cookie, sent=time.monotonic())
            self.logger.debug(
                "FORWARD: switch=%s %s -> %s out_port=%s idle_timeout=%s",
                dpid,
                ip_pkt.src if ip_pkt else src_mac,
                ip_pkt.dst if ip_pkt else dst_mac,
                out_port,
                FORWARD_IDLE_TIMEOUT,
            )

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data
        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data,
        )
        datapath.send_msg(out)
