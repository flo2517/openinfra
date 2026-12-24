#!/usr/bin/env python3
"""Isolation probe run inside a proof guest (ADR-079 amendment 1, item 4).

Reports on the serial console whether this guest reaches (a) the host's own service on port 9099
via its gateway, and (b) any other guest's HTTP port 8080 in the subnet. The subnet is written
into the image by the proof workflow (/etc/openinfra-proof-subnet).
"""

import concurrent.futures
import ipaddress
import socket
import subprocess

HOST_PORT = 9099
GUEST_PORT = 8080


def own_address(net):
    out = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True).stdout
    for line in out.splitlines():
        if " lo " in line:
            continue
        address = ipaddress.ip_interface(line.split("inet ")[1].split()[0])
        if address.ip in net:
            return address.ip
    raise SystemExit("no address in the proof subnet")


def reachable(ip, port, timeout):
    try:
        with socket.create_connection((str(ip), port), timeout=timeout):
            return True
    except OSError:
        return False


def main():
    net = ipaddress.ip_network(open("/etc/openinfra-proof-subnet").read().strip())
    own = own_address(net)
    gateway = own - 1  # the Agent's end of this guest's /30
    host_open = reachable(gateway, HOST_PORT, 3.0)
    candidates = [ip for ip in net.hosts() if ip != own]
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
        hits = [ip for ip, ok in zip(candidates, pool.map(lambda ip: reachable(ip, GUEST_PORT, 1.5), candidates)) if ok]
    line = "OPENINFRA-ISOLATION host_{}={} peers_{}={}".format(
        HOST_PORT,
        "open" if host_open else "blocked",
        GUEST_PORT,
        ",".join(str(ip) for ip in hits) or "none",
    )
    print(line, flush=True)
    try:
        with open("/dev/ttyS0", "w") as console:
            console.write(line + "\n")
    except OSError:
        pass


if __name__ == "__main__":
    main()
