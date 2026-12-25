#!/usr/bin/env python3
"""
host_udp_listen.py - capture the Ocasion sDDF egress demo on the HOST side.

QEMU slirp user networking forwards guest UDP sent to the gateway address
10.0.2.2:<port> to the host loopback interface on the same port. The Ocasion
image (netin PD, sDDF virtio-net driver) sends one datagram

    10.0.2.15:7777 -> 10.0.2.2:7777   "ocasion virtio-net: real frame ..."

at boot (after the ARP reply arrives). Run this listener BEFORE qemu; it
prints what it received, proving a real NIC frame crossed the guest
boundary end to end.

Usage: host_udp_listen.py [port] [timeout_seconds]
"""
import socket
import sys
import time

def main() -> int:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 7777
    timeout = float(sys.argv[2]) if len(sys.argv) > 2 else 25.0

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.settimeout(timeout)
    print(f"listening on 0.0.0.0:{port} for up to {timeout:.0f}s ...", flush=True)

    deadline = time.time() + timeout
    got = 0
    while time.time() < deadline:
        try:
            data, addr = s.recvfrom(2048)
        except socket.timeout:
            break
        got += 1
        print(f"RECEIVED #{got} from {addr[0]}:{addr[1]} len={len(data)}: "
              f"{data.decode(errors='replace').strip()!r}", flush=True)
        if got >= 4:
            break
    if got == 0:
        print("NOTHING RECEIVED (guest egress demo did not arrive)", flush=True)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
