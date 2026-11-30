"""Configuration shared by the NetGuardian scripts."""
import os
import math
import ipaddress

CONTROLLER_IP = os.getenv("NETGUARDIAN_CONTROLLER_IP", "127.0.0.1")
CONTROLLER_PORT = int(os.getenv("NETGUARDIAN_CONTROLLER_PORT", "6633"))

HOSTS = {
    "h1": {"ip": "10.0.1.11", "prefix": 16, "mac": "00:00:00:00:01:11", "switch": "s1", "dpid": 1},
    "h2": {"ip": "10.0.1.12", "prefix": 16, "mac": "00:00:00:00:01:12", "switch": "s1", "dpid": 1},
    "h3": {"ip": "10.0.2.21", "prefix": 16, "mac": "00:00:00:00:02:11", "switch": "s2", "dpid": 2},
    "h4": {"ip": "10.0.2.22", "prefix": 16, "mac": "00:00:00:00:02:12", "switch": "s2", "dpid": 2},
    "h5": {"ip": "10.0.2.23", "prefix": 16, "mac": "00:00:00:00:02:13", "switch": "s2", "dpid": 2},
    "h6": {"ip": "10.0.3.31", "prefix": 16, "mac": "00:00:00:00:03:11", "switch": "s3", "dpid": 3},
    "h7": {"ip": "10.0.3.40", "prefix": 16, "mac": "00:00:00:00:03:20", "switch": "s3", "dpid": 3},
    "h8": {"ip": "10.0.3.99", "prefix": 16, "mac": "00:00:00:00:03:99", "switch": "s3", "dpid": 3},
}
HOSTS_BY_IP = {details["ip"]: name for name, details in HOSTS.items()}
SWITCHES = {"s1": {"dpid": 1}, "s2": {"dpid": 2}, "s3": {"dpid": 3}}

PROTECTED_SERVER_IP = HOSTS["h7"]["ip"]
GUEST_HOST_IP = HOSTS["h6"]["ip"]
SECURITY_TEST_HOST_IP = HOSTS["h8"]["ip"]

# Learned forwarding rules expire after 5 idle seconds (Task 2).
FORWARD_IDLE_TIMEOUT = 5
TABLE_MISS_PRIORITY = 0
FORWARD_PRIORITY = 10
POLICY_DROP_PRIORITY = 100
MITIGATION_DROP_PRIORITY = 500

# Read and validate numeric experiment settings.
def positive_number(name, default, maximum=None):
    value = float(os.getenv(name, str(default)))
    if not math.isfinite(value) or value <= 0 or (maximum is not None and value > maximum):
        raise ValueError(f"{name} must be finite, positive and within its documented range")
    return value


def positive_integer(name, default, maximum=65535):
    value = int(os.getenv(name, str(default)))
    if not 1 <= value <= maximum:
        raise ValueError(f"{name} must be an integer in 1..{maximum}")
    return value


DETECTION_WINDOW_SECONDS = positive_number("NETGUARDIAN_DETECTION_WINDOW", 2)
NEW_FLOW_RATE_THRESHOLD = positive_number("NETGUARDIAN_FLOW_RATE_THRESHOLD", 10)
MITIGATION_SECONDS = positive_integer("NETGUARDIAN_MITIGATION_SECONDS", 10)
MONITOR_INTERVAL_SECONDS = positive_number("NETGUARDIAN_MONITOR_INTERVAL", 1)
STATS_TIMEOUT_SECONDS = positive_number("NETGUARDIAN_STATS_TIMEOUT", 1)
INSTALL_TIMEOUT_SECONDS = positive_number("NETGUARDIAN_INSTALL_TIMEOUT", 2)
CONFIRMATION_GRACE_SECONDS = MONITOR_INTERVAL_SECONDS + STATS_TIMEOUT_SECONDS + 1
TCP_SERVER_PORT = positive_integer("NETGUARDIAN_TCP_SERVER_PORT", 5001)
OUTPUT_DIR = os.getenv("NETGUARDIAN_OUTPUT_DIR", "results")
RUN_ID = os.getenv("NETGUARDIAN_RUN_ID", "manual")
EXPECTED_DPIDS = tuple(details["dpid"] for details in SWITCHES.values())
# Expected switch ports follow the addLink order in topology.py.
EXPECTED_SWITCH_PORTS = {
    1: frozenset({1, 2, 3}), 2: frozenset({1, 2, 3, 4, 5}), 3: frozenset({1, 2, 3, 4}),
}
SECURITY_EVIDENCE_ERROR = "security_evidence_incomplete"
POLICY_COOKIE = 0x4E470010

ipaddress.IPv4Address(CONTROLLER_IP)

if not CONTROLLER_IP or not OUTPUT_DIR or not RUN_ID:
    raise ValueError("Controller address, output directory and run identifier must be nonempty")
if not 1 <= CONTROLLER_PORT <= 65535:
    raise ValueError("Controller port must be in 1..65535")
if MONITOR_INTERVAL_SECONDS + STATS_TIMEOUT_SECONDS >= FORWARD_IDLE_TIMEOUT:
    raise ValueError("Polling interval plus statistics timeout must be below the 5-second idle timeout")
if MITIGATION_SECONDS <= INSTALL_TIMEOUT_SECONDS + 2:
    raise ValueError("Mitigation must exceed installation timeout plus 2 seconds for verification")
