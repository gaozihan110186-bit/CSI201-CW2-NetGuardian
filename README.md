# NetGuardian — Enterprise SDN Management Platform

**CSI201 Introduction to Networking · Coursework II · Group 26 · AY 2026/27**

NetGuardian is a Python-based software-defined networking (SDN) platform built with Mininet, Ryu and Open vSwitch (OVS). It integrates network deployment, Layer-2 forwarding, Layer-3 access control, traffic generation, network monitoring, intrusion detection and automatic mitigation within a controlled enterprise network emulation.

## Features

- **Task 1 — Network deployment:** eight hosts, three OpenFlow 1.3 switches and one remote Ryu controller.
- **Task 2 — Forwarding and policy enforcement:** per-switch MAC learning, dynamic forwarding rules and guest access restrictions.
- **Task 3 — Traffic generation and monitoring:** configurable ICMP and TCP workloads, periodic flow and port statistics, CSV logs and two SVG monitoring plots.
- **Task 4 — Intrusion detection and mitigation:** TCP five-tuple identification, configurable new-flow-rate detection, temporary DROP rules and automatic recovery.
- **Task 5 — Integration and evaluation:** one integrated functional test followed by five independent performance trials, with validation checks, startup diagnostics, exception tracebacks and statistical summaries.

## Repository structure

```text
Codes/
├── topology.py             # Mininet topology and network startup
├── controller.py           # MAC learning, access control, IDS and mitigation
├── traffic_generator.py    # ICMP/TCP workloads, TCP probes and echo server
├── monitoring.py           # OpenFlow statistics, CSV recording and SVG plots
├── Experiment.py           # Integration, performance evaluation and startup diagnostics
├── config.py               # Shared addresses, priorities and experiment settings
├── common.py               # CSV, JSON, timestamp and validation utilities
└── netguardian_events.py    # Shared Ryu flow-statistics event
Test_Evidence/              # Archived experimental screenshots, grouped by task
Report/                     # Coursework report materials
README.md
```

The scripts generate experimental evidence under `Codes/results/` by default. Report and video materials are separate from the executable Python modules.

## Requirements

Run the network experiments in the module-provided Ubuntu virtual machine with its supplied software:

- Python 3
- Mininet
- Ryu (`ryu-manager`)
- Open vSwitch (`ovs-vsctl`, `ovs-ofctl`)
- OpenFlow 1.3
- Linux `ping` and permission to run Mininet as root

No additional plotting packages are required; the monitoring graphs are generated using the Python standard library. Use the course VM's installed packages rather than installing unapproved dependencies.

## Network topology

The three switches are connected in a line (`s1 — s2 — s3`) and managed by the Ryu controller `c0` at `127.0.0.1:6633` by default.

| Host | Role | IPv4 address | Switch |
| --- | --- | --- | --- |
| h1 | Administrator 1 | 10.0.1.11/16 | s1 |
| h2 | Administrator 2 | 10.0.1.12/16 | s1 |
| h3 | Staff 1 | 10.0.2.21/16 | s2 |
| h4 | Staff 2 | 10.0.2.22/16 | s2 |
| h5 | Engineering | 10.0.2.23/16 | s2 |
| h6 | Guest | 10.0.3.31/16 | s3 |
| h7 | Protected enterprise server | 10.0.3.40/16 | s3 |
| h8 | Security test host | 10.0.3.99/16 | s3 |

Host IP and MAC assignments are defined in `config.py`. The switches use OpenFlow 1.3 and secure fail mode. Hosts h1–h5 are permitted to access h7; IPv4 traffic from h6 to h7 is denied, while unrelated guest communication is permitted. Host h8 can access h7 when no mitigation rule is active.

## Running the integrated experiment

From the repository root, run the following in the course Ubuntu VM:

```bash
cd Codes
sudo python3 Experiment.py
```

Do not start a separate controller or Mininet session before running this command. The experiment runner starts Ryu, Mininet and the TCP echo service itself, and checks for an occupied controller port or existing `s1`, `s2` and `s3` bridges before deployment.

The runner performs one integrated functional test, then five independently initialized performance trials. It checks authorized access, guest restrictions, low-rate and high-rate traffic, statistics collection, mitigation, legitimate access during mitigation and recovery as applicable to each session. It also checks monitoring validity and cleans up resources between sessions. A non-blocking file lock at `/tmp/netguardian-coursework.lock` prevents concurrent automated runners.

To explicitly select the default experiment settings:

```bash
sudo python3 Experiment.py --runs 5 --threshold 10 --window 2 \
  --mitigation 10 --monitor-interval 1 --high-rate 30 --high-duration 6
```

Exactly five performance trials are required. A failed trial or missing plot prevents the complete evaluation from being marked successful. The runner prints the evidence directory when it finishes. Startup stages are timestamped in `startup.log`; if an ordinary session exception occurs, the full Python traceback is recorded in `exception_traceback.log` alongside the failure reason in `result.json`. A failed functional demonstration prevents the five performance trials from starting, and a cleanup failure stops further trials.

## Manual operation

Manual operation is an alternative to the automated experiment, not a prerequisite.

For the Task 1 baseline, use the course-provided basic Ryu learning-switch application with OpenFlow 1.3 and the matching controller port. Start `topology.py` as shown below and run `nodes`, `net`, `dump` and `pingall` in the Mininet CLI. The baseline connectivity test is conducted before applying NetGuardian's guest access policy.

For the integrated controller and monitoring application, open two terminals in the `Codes/` directory.

**Terminal 1 — Start Ryu and monitoring:**

```bash
export NETGUARDIAN_OUTPUT_DIR="$PWD/results/manual_$(date +%Y%m%d_%H%M%S)"
export NETGUARDIAN_RUN_ID="$(basename "$NETGUARDIAN_OUTPUT_DIR")"
export PYTHONPATH="$PWD${PYTHONPATH:+:$PYTHONPATH}"
ryu-manager --ofp-listen-host 127.0.0.1 --ofp-tcp-listen-port 6633 monitoring controller
```

Use a fresh output directory for each controller session. Keep this terminal running.

**Terminal 2 — Start the topology:**

```bash
sudo python3 topology.py
```

At the Mininet prompt, the following commands verify the access policy and inspect the flow table:

```text
nodes
net
dump
h1 ping -c 3 10.0.3.40
h6 ping -c 3 -W 1 10.0.3.40
h6 ping -c 3 10.0.1.11
sh ovs-ofctl -O OpenFlow13 dump-flows s3
```

The authorized and unrelated guest probes should succeed; h6-to-h7 IPv4 probes should be blocked. A full `pingall` is not expected to achieve zero packet loss after the access policy is enabled.

For application traffic, start the echo service and generate workloads inside the corresponding Mininet hosts:

```text
h7 python3 traffic_generator.py --server --listen-port 5001 &
h1 python3 traffic_generator.py --mode icmp --dst 10.0.3.40 --rate 2 --duration 3
h1 python3 traffic_generator.py --mode tcp --dst 10.0.3.40 --port 5001 --rate 2 --duration 3
h8 python3 traffic_generator.py --mode new-flows --dst 10.0.3.40 --port 5001 --rate 2 --duration 6
```

The low-rate h8 workload is intended to remain below the detection threshold. Use the integrated experiment for the complete controlled high-rate detection, blocking and recovery verification. All security workloads are intended solely for the isolated coursework Mininet network.

Exit the Mininet CLI with `exit`, then stop the Ryu process with Ctrl+C. Stop any manually started background echo service if it remains running. Do not run manual and automated sessions concurrently.

After stopping the controller, generate the two monitoring graphs from the manual session using the same output directory (Terminal 1):

```bash
python3 monitoring.py --plot --input-dir "$NETGUARDIAN_OUTPUT_DIR"
```

## Default settings

| Setting | Default |
| --- | --- |
| Controller endpoint | `127.0.0.1:6633` |
| TCP echo port | `5001` |
| Monitoring interval | 1 s |
| Statistics request timeout | 1 s |
| Detection window | 2 s |
| New-flow-rate threshold | 10 flows/s (strictly exceeded to trigger) |
| Mitigation hard timeout | 10 s |
| Learned forwarding idle timeout | 5 s |

| OpenFlow rule | Priority |
| --- | ---: |
| Table-miss | 0 |
| Learned forwarding | 10 |
| Permanent guest policy DROP | 100 |
| Temporary mitigation DROP | 500 |

The integrated runner exposes the experiment settings through command-line options. Shared settings can also be configured through the `NETGUARDIAN_*` environment variables in `config.py`. The polling interval plus statistics timeout must remain below the forwarding idle timeout.

## Experimental evidence and results

Each automated evaluation creates a unique directory under `Codes/results/experiment_<id>/`, with one `functional_<id>/` directory and five `run_<number>_<id>/` directories if all sessions are reached.

| Output | Contents |
| --- | --- |
| `flow_stats.csv` | Per-switch flow counts, packet/byte counts and average flow duration |
| `port_stats.csv` | Per-port counters, sample status and measured byte increments |
| `monitor_rounds.csv` | Polling-round completeness, active flow counts and traffic validity |
| `ids_windows.csv` | Confirmed/unconfirmed new-flow counts by detection window |
| `security_events.csv` | Security alerts and mitigation lifecycle events |
| `active_flows_over_time.svg` | Total active non-table-miss entries across the switches |
| `traffic_volume_over_time.svg` | Aggregate switch-port RX and TX byte increments |
| `ryu.log`, workload logs and JSON files | Controller, traffic, verification and cleanup evidence |
| `startup.log` | Timestamped startup stages, from controller-port checks through completed startup |
| `startup_ovs_bridges.txt` | Recorded output of the initial OVS bridge inspection |
| `exception_traceback.log` | Full Python traceback when an ordinary session exception is caught |
| `startup_ovs_bridges_*.bin`, `ovs_evidence_*.bin`, `plot_output_*.bin` | Original command output bytes saved only when UTF-8 decoding fails |
| `plot_generation.log` | Plotting command output and any plotting failure diagnostics |
| `result.json` | Session validity, measurements, cleanup status and failure reason (if any) |
| `performance_metrics.csv` | Four performance metrics for each quantitative trial |
| `performance_summary.csv` / `.json` | Mean, sample standard deviation and evaluation status |

The last two summary entries are written in the evaluation's parent directory. The other outputs are session-level records when their corresponding steps are reached.

Performance metrics:

- **Average RTT (ms):** five measured h1-to-h7 ICMP probes following two warm-up probes; all five measured probes must receive replies.
- **Average active flows:** arithmetic mean of the total non-table-miss entries across all three switches during the measurement interval; complete rounds and valid port deltas are required.
- **Intrusion detection time (ms):** elapsed time from the first high-rate TCP connection attempt to detection.
- **Mitigation response time (ms):** elapsed time from detection to verified DROP-rule installation.

Check `performance_summary.json` for `assessment_complete: true`, `plots_complete: true` and `valid_runs: 5` before treating the evaluation as complete. Preserve failure logs for diagnosis. Experimental values depend on the VM and run; use the actual generated evidence rather than assumed results.

The runner stores intrusion detection time in milliseconds (`intrusion_detection_time_ms`); divide by 1,000 when reporting it in seconds. RTT and mitigation response time are also stored in milliseconds.

## Startup diagnostics and troubleshooting

The experiment runner includes targeted handling for non-UTF-8 external command output. During the initial OVS bridge inspection, bridge names are checked against the original bytes, and undecodable output is preserved in a `.bin` file with an escaped text representation in the startup log output file. Plotting command output is handled similarly. Successful OVS flow/protocol evidence commands are decoded strictly: undecodable evidence is preserved, but the session fails rather than accepting unreliable rule or protocol evidence. JSON and CSV evidence is still read using strict UTF-8 decoding; malformed data is not silently repaired.

If a session fails:

1. Locate its `functional_<id>/` or `run_<number>_<id>/` directory within the reported evidence directory.
2. Inspect `startup.log` for the last recorded startup stage and `exception_traceback.log` for the exception and source location, if present.
3. Check `result.json`, `ryu.log`, `cleanup.json` and any saved `.bin` command output. Inspect `plot_generation.log` if a plot could not be produced.
4. Resolve the underlying problem and verify that the previous controller and Mininet session have stopped before rerunning the integrated experiment.

These diagnostics improve fault localization and handling of external command output. They do not guarantee that decoding exceptions inside Mininet or other dependencies cannot occur. Failed runs remain invalid; the runner does not silently retry or substitute measurements to obtain five successful trials. Retain the original failed evidence separately from any subsequent complete evaluation.

## Scope and limitations

- The IDS monitors the designated h8-to-h7 TCP scenario rather than all possible network threats. Its fixed detection window and threshold are sensitive to traffic timing and workload characteristics.
- TCP workload rates refer to application operations or connection attempts, not individual wire packets. Actual achieved rates may differ from configured targets.
- Traffic volume is aggregate switch-port activity, not end-to-end throughput. A packet may contribute to counters on multiple ports and switches.
- The first port sample establishes a counter baseline; invalid or missing increments are not treated as valid traffic measurements.
- The platform uses a single controller and does not provide a secured control channel or cryptographic host authentication. It is intended for the controlled course environment, not production deployment.

## Course context

Developed by Group 26 for CSI201 Coursework II, following the NetGuardian specification and the course laboratories on SDN deployment, programmable forwarding and OpenFlow monitoring. The team's coursework report contains the design discussion, experimental findings, references, individual contributions and AI-use acknowledgment.
