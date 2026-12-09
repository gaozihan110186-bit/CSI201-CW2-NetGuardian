# NetGuardian

**CSI201 Coursework II · Group 26 · AY 2026/27**

NetGuardian is a Python-based enterprise SDN management platform built with Mininet, Ryu and Open vSwitch. The coursework covers five tasks: network deployment, MAC learning and access control, traffic generation and monitoring, intrusion detection and automatic mitigation, and system integration with five independent performance runs.

## Repository Structure

| Folder | Contents |
| --- | --- |
| `Codes/` | Python source code |
| `Test_Evidence/` | Test screenshots |
| `Report/` | Coursework report |

## Usage

Run the platform in the supplied Ubuntu VM with Python 3, Mininet, Ryu and Open vSwitch.

From the repository root:

```bash
cd Codes
sudo python3 Experiment.py --runs 5
```

The program starts the controller and network, performs an integrated functional test, and conducts five performance runs. Stop any existing controller or Mininet session before running it.

By default, detection uses a 2-second window and triggers when the new-flow rate exceeds 10 flows/s. The temporary blocking rule expires after 10 seconds.

See the [report](Report/Report_Coursework_II.pdf) for the design, implementation and experimental results.
