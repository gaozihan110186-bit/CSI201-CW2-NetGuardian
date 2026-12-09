# NetGuardian

**CSI201 Coursework II · Group 26 · AY 2026/27**

NetGuardian is an SDN management platform built with Python, Mininet, Ryu and Open vSwitch. It implements MAC learning, IPv4 access control, traffic monitoring, new-flow-rate intrusion detection and temporary mitigation.

## Repository

| Path | Contents |
| --- | --- |
| `Codes/` | Python source files |
| `Report/` | Coursework report |
| `Test_Evidence/` | Experimental screenshots |

The main modules are `topology.py`, `controller.py`, `traffic_generator.py`, `monitoring.py` and `Experiment.py`. Shared settings and utilities are provided by `config.py`, `common.py` and `netguardian_events.py`.

## Requirements

Use the supplied Ubuntu VM with Python 3, Mininet, Ryu and Open vSwitch. No additional plotting packages are required.

## Run

From the repository root:

```bash
cd Codes
sudo python3 Experiment.py --runs 5
```

The runner starts the controller, network and TCP echo server, performs an integrated functional test, and conducts five independent performance runs. Stop any existing controller or Mininet session before running it.

Results are saved under `Codes/results/experiment_<id>/`. The output directory is printed when execution finishes.

## Network and Settings

The topology contains eight hosts and three switches connected as `s1–s2–s3`. Hosts h1–h5 may access server h7. IPv4 traffic from guest h6 to h7 is blocked. Host h8 generates the security-test traffic.

| Setting | Default |
| --- | --- |
| OpenFlow version | 1.3 |
| Controller | `127.0.0.1:6633` |
| TCP echo port | `5001` |
| Statistics polling interval | 1 s |
| Detection window | 2 s |
| Detection threshold | Above 10 new flows/s |
| Mitigation timeout | 10 s |
| Forwarding idle timeout | 5 s |

## Outputs

Each session records flow and port statistics, IDS windows, security events, controller logs and verification results. Two monitoring plots show active flows and traffic volume over time.

The evaluation directory also contains:

- `performance_metrics.csv`: measurements for each run.
- `performance_summary.csv` and `.json`: means, sample standard deviations and completion status.

Detection time is stored in milliseconds and converted to seconds in the report.

## Evaluation Results

| Metric | Five-run mean |
| --- | ---: |
| RTT | 0.0408 ms |
| Active non-table-miss flow entries | 39.06 |
| Intrusion detection time | 1.3388 s |
| Mitigation response time | 2.984 ms |

The security test verified no alert under low-rate traffic, detection above the threshold, blocking of h8 during mitigation, continued legitimate access and automatic recovery.

See [the report](Report/Report_Coursework_II.pdf) for the design, methodology and experimental analysis.
