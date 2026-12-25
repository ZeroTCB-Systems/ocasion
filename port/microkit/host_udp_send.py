#!/usr/bin/env python3
"""
host_udp_send.py - ingress half of the Ocasion sDDF demo: send a datagram
from the HOST into the guest through QEMU slirp hostfwd
(run_qemu.sh maps host 127.0.0.1:9001 -> guest 10.0.2.15:7777).

The guest's netin PD receives it as a REAL frame from the virtio-net
device via the sDDF driver and logs the payload.

Usage: host_udp_send.py [port] [delay_seconds] [message]
The optional message replaces the default greeting - used by
scripts/crash_demo.sh to drive the appd demo fault point
(payload "OCFAULT" crashes the appd PD on purpose, see PORT_NOTES §11).
"""
import socket
import sys
import time

port = int(sys.argv[1]) if len(sys.argv) > 1 else 9001
delay = float(sys.argv[2]) if len(sys.argv) > 2 else 4.0
msg = sys.argv[3].encode() if len(sys.argv) > 3 else \
    b"hello ocasion - real rx frame from the host (slirp hostfwd)"
time.sleep(delay)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
s.sendto(msg, ("127.0.0.1", port))
print(f"sent {len(msg)} bytes to 127.0.0.1:{port}: {msg.decode()!r}")
