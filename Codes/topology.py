#!/usr/bin/env python3
"""Mininet topology and network startup for NetGuardian."""
from mininet.net import Mininet
from mininet.topo import Topo
from mininet.cli import CLI
from mininet.node import Host, OVSKernelSwitch, RemoteController
from mininet.log import setLogLevel, info

from config import CONTROLLER_IP, CONTROLLER_PORT, HOSTS, SWITCHES


class NetGuardianTopo(Topo):
    """Three switches connected in a line with eight attached hosts."""

    def build(self):
        hosts = {}
        for name, details in HOSTS.items():
            hosts[name] = self.addHost(
                name,
                ip=f'{details["ip"]}/{details["prefix"]}',
                mac=details["mac"],
            )

        switches = {}
        for name, details in SWITCHES.items():
            switches[name] = self.addSwitch(
                name,
                dpid=f'{details["dpid"]:016x}',
                protocols="OpenFlow13",
                failMode="secure",
            )

        # Connect each host group to its assigned switch.
        for host_name in ("h1", "h2"):
            self.addLink(hosts[host_name], switches["s1"])
        for host_name in ("h3", "h4", "h5"):
            self.addLink(hosts[host_name], switches["s2"])
        for host_name in ("h6", "h7", "h8"):
            self.addLink(hosts[host_name], switches["s3"])

        # Connect the switches in a line.
        self.addLink(switches["s1"], switches["s2"])
        self.addLink(switches["s2"], switches["s3"])


def create_network():
    """Build and start the topology with the remote Ryu controller."""
    net = Mininet(
        topo=NetGuardianTopo(),
        controller=None,
        switch=OVSKernelSwitch,
        host=Host,
        autoSetMacs=False,
        build=False,
    )
    try:
        net.build()
        net.addController("c0", controller=RemoteController,
                          ip=CONTROLLER_IP, port=CONTROLLER_PORT)
        net.start()
        if not net.waitConnected(timeout=10):
            raise RuntimeError("Not all three switches connected to Ryu")
    except BaseException:
        net.stop()
        raise

    info("\n*** NetGuardian topology started\n")
    info(f"*** Ryu controller: {CONTROLLER_IP}:{CONTROLLER_PORT}\n")
    info("*** Switches: s1, s2, s3 (OpenFlow 1.3)\n")
    for name, details in HOSTS.items():
        info(
            f'{name}: {details["ip"]}/{details["prefix"]} '
            f'MAC={details["mac"]} -> {details["switch"]}\n'
        )
    return net


def main():
    setLogLevel("info")
    net = create_network()
    try:
        CLI(net)
    finally:
        net.stop()
        info("*** NetGuardian topology stopped\n")


if __name__ == "__main__":
    main()
