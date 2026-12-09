# NetGuardian

**CSI201 Coursework II · Group 26 · AY 2026/27**

NetGuardian is an SDN management platform built with Python, Mininet, Ryu and Open vSwitch. It provides network deployment, MAC learning, IPv4 access control, traffic monitoring, intrusion detection and automatic mitigation.

## Repository

| Folder | Contents |
| --- | --- |
| `Codes/` | Python source code |
| `Test_Evidence/` | Test screenshots |
| `Report/` | Coursework report |

## Run

Use the supplied Ubuntu VM with Python 3, Mininet, Ryu and Open vSwitch.

From the repository root:

```bash
cd Codes
sudo python3 Experiment.py --runs 5
```

The program starts the controller and network, performs an integrated functional test, and conducts five independent performance runs. Stop any existing controller or Mininet session before running it.

## Network

The topology contains eight hosts and three OpenFlow 1.3 switches connected as `s1–s2–s3`.

- Hosts h1–h5 are permitted to access server h7.
- IPv4 traffic from guest h6 to h7 is blocked.
- Host h8 generates controlled security-test traffic.
- Temporary mitigation blocks h8-to-h7 TCP traffic while allowing legitimate access, followed by automatic recovery.

## Default Settings

| Setting | Value |
| --- | --- |
| Controller | `127.0.0.1:6633` |
| TCP server port | `5001` |
| Monitoring interval | 1 s |
| Detection window | 2 s |
| Detection threshold | Above 10 new flows/s |
| Mitigation timeout | 10 s |
| Forwarding idle timeout | 5 s |

## Report and Test Evidence

Test screenshots are available in `Test_Evidence/`.

The [coursework report](Report/Report_Coursework_II.pdf) presents the system design, implementation, testing and five-run performance evaluation.
