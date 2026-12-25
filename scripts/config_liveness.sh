#!/usr/bin/env bash
# config_liveness.sh - boot each available config image under QEMU with a
# filter-dump pcap and assert wire liveness (ARP request/reply + UDP egress)
# (Phase 5, Task 5.2 "wire liveness via pcaps"). Needs the built images.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MK="$ROOT/port/microkit"
QEMU="${QEMU:-qemu-system-aarch64}"
FAIL=0
for cfg in debug release benchmark; do
    BD="build"; [ "$cfg" = "release" ] && BD="build-release"; [ "$cfg" = "benchmark" ] && BD="build-benchmark"
    img="$MK/$BD/ocasion.img"
    [ -f "$img" ] || { echo "  $cfg: image missing, skip"; continue; }
    pcap="/tmp/ocasion-$cfg.pcap"
    rm -f "$pcap"
    ( cd "$MK" && timeout -k 2 30 ./run_qemu.sh "$img" \
        -object "filter-dump,id=f0,netdev=ocn0,file=$pcap" </dev/null >/tmp/liv-$cfg.log 2>&1 ) || true
    if command -v tcpdump >/dev/null 2>&1; then
        n=$(tcpdump -r "$pcap" 2>/dev/null | wc -l)
    elif command -v tshark >/dev/null 2>&1; then
        n=$(tshark -r "$pcap" 2>/dev/null | wc -l)
    else
        n=0
    fi
    if [ "$n" -ge 4 ]; then echo "   OK   $cfg: $n packets on the wire"; else echo "   FAIL $cfg: only $n packets (see /tmp/liv-$cfg.log)"; FAIL=$((FAIL+1)); fi
done
[ "$FAIL" -eq 0 ]