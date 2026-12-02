#!/usr/bin/env python3
"""
CLO 3 routed baseline for the SDN project.

Topology:
    h1 (10.1.0.10) --- r1 --- r2 --- h2 (10.3.0.10)
    Subnet A: 10.1.0.0/24  (h1 and r1 eth0)
    Subnet B: 10.2.0.0/24  (r1 eth1 and r2 eth0)
    Subnet C: 10.3.0.0/24  (r2 eth1 and h2)

The middle link (subnet B) gets a rate limit (tbf) plus delay and loss (netem).

Run:
    sudo python3 clo3_routed_baseline.py
Use "--auto" to run the checks, save the output to clo3_output.txt, and exit.
"""
import sys

from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import Node


class LinuxRouter(Node):
    """A Mininet host that forwards packets."""

    def config(self, **params):
        super().config(**params)
        self.cmd("sysctl -w net.ipv4.ip_forward=1")

    def terminate(self):
        self.cmd("sysctl -w net.ipv4.ip_forward=0")
        super().terminate()


def add_impairment(node, intf):
    """Rate limit with tbf, then add delay and loss with netem."""
    node.cmd("tc qdisc del dev %s root 2>/dev/null || true" % intf)
    node.cmd("tc qdisc add dev %s root handle 1: tbf rate 20mbit burst 32kbit latency 400ms" % intf)
    node.cmd("tc qdisc add dev %s parent 1:1 handle 10: netem delay 25ms loss 1%%" % intf)


def build():
    net = Mininet(link=TCLink, autoSetMacs=True)

    # Routers get their IPs from the link params below.
    r1 = net.addHost("r1", cls=LinuxRouter, ip=None)
    r2 = net.addHost("r2", cls=LinuxRouter, ip=None)
    h1 = net.addHost("h1", ip="10.1.0.10/24", defaultRoute="via 10.1.0.1")
    h2 = net.addHost("h2", ip="10.3.0.10/24", defaultRoute="via 10.3.0.1")

    # Subnet A
    net.addLink(h1, r1, intfName2="r1-eth0", params2={"ip": "10.1.0.1/24"})
    # Subnet B
    net.addLink(r1, r2, intfName1="r1-eth1", intfName2="r2-eth0",
                params1={"ip": "10.2.0.1/24"}, params2={"ip": "10.2.0.2/24"})
    # Subnet C
    net.addLink(r2, h2, intfName1="r2-eth1", params1={"ip": "10.3.0.1/24"})

    return net, r1, r2, h1, h2


def collect(net, r1, r2, h1, h2):
    out = []
    out.append("--- r1 routing table ---\n" + r1.cmd("ip route"))
    out.append("--- r2 routing table ---\n" + r2.cmd("ip route"))
    out.append("--- ping h1 to h2 ---\n" + h1.cmd("ping -c 10 10.3.0.10"))
    out.append("--- traceroute h1 to h2 ---\n" + h1.cmd("traceroute -n 10.3.0.10"))
    out.append("--- tc stats r1-eth1 ---\n" + r1.cmd("tc -s qdisc show dev r1-eth1"))
    out.append("--- tc stats r2-eth0 ---\n" + r2.cmd("tc -s qdisc show dev r2-eth0"))
    return "\n".join(out)


def run():
    net, r1, r2, h1, h2 = build()
    net.start()

    # Static routes between the far subnets
    r1.cmd("ip route add 10.3.0.0/24 via 10.2.0.2")
    r2.cmd("ip route add 10.1.0.0/24 via 10.2.0.1")

    add_impairment(r1, "r1-eth1")
    add_impairment(r2, "r2-eth0")

    text = collect(net, r1, r2, h1, h2)
    print(text)

    if "--auto" in sys.argv:
        with open("clo3_output.txt", "w") as f:
            f.write(text)
        print("\nSaved to clo3_output.txt")
    else:
        print("\nMininet CLI is open. Take your screenshots, then type exit.")
        CLI(net)

    net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    run()
