#!/usr/bin/env bash
# crash_demo.sh - live crash-containment demo for the Microkit port.
#
# Boots the shipped image under QEMU, drives the appd demo fault point from
# the host over the wire (UDP payload "OCFAULT" -> the appd PD crashes on
# purpose, see mk_common.h MK_CRASH_TRIGGER), and watches the broker's
# fault() restart policy contain it:
#
#   crash#1..#3  -> FAULT child=appd crash#N: RESTART (budget=3, contained)
#   crash#4      -> FAULT child=appd crash#4: QUARANTINE (PD stopped)
#   afterwards   -> broker timer ticks keep flowing: PD crash != system crash
#
# Transcript: port/microkit/boot-qemu-aarch64-crash.log
# Assertions here are the smoke set; the strict replay lives in the BDD
# suite (bin/bdd_qemu <rng> <norng> <crash>, containment scenario).
#
# QEMU harness notes (PORT_NOTES §8): stdin must stay detached
# (< /dev/null) and the run must be bounded by timeout -k, or a -serial
# mon:stdio QEMU can linger and hold the caller's pipe.
set -u

HERE="$(cd "$(dirname "$0")/../port/microkit" && pwd)"
cd "$HERE"

IMG="${1:-build/ocasion.img}"
# QEMU discovery: honor the environment first (QEMU/QEMU_DATA/LD_LIBRARY_PATH),
# else fall back to the vendored QEMU root (../../tools/qroot, see PORT_NOTES
# §8 - it needs its lib dir on LD_LIBRARY_PATH) and finally PATH.
QROOT="${OC_QROOT:-$(cd "$HERE/../.." && pwd)/tools/qroot/qroot}"
if [ -z "${QEMU:-}" ] && [ -x "$QROOT/usr/bin/qemu-system-aarch64" ]; then
    export QEMU="$QROOT/usr/bin/qemu-system-aarch64"
    export QEMU_DATA="${QEMU_DATA:-$QROOT/usr/share/qemu}"
    export LD_LIBRARY_PATH="${LD_LIBRARY_PATH:-$QROOT/usr/lib/x86_64-linux-gnu:$QROOT/lib/x86_64-linux-gnu}"
fi
TLOG="boot-qemu-aarch64-crash.log"
PORT="${OC_UDP_PORT:-9001}"
RUNSEC="${OC_RUNSEC:-26}"
[ -f "$IMG" ] || { echo "no image at $IMG (build it first: make microkit)"; exit 1; }

rm -f "$TLOG"

# wire driver: one hello (normal echo path) + four crash triggers
for spec in "5:" "8:OCFAULT" "10:OCFAULT" "12:OCFAULT" "14:OCFAULT"; do
    d="${spec%%:*}"; m="${spec#*:}"
    python3 host_udp_send.py "$PORT" "$d" "$m" >/dev/null 2>&1 &
done

# boot (stdin detached, hard kill at RUNSEC - see §8)
timeout -k 2 "$RUNSEC" ./run_qemu.sh "$IMG" < /dev/null > "$TLOG" 2>&1 &
QPID=$!
wait $QPID 2>/dev/null

echo "== crash containment demo: $TLOG =="
r=0
ck() { # ck <count> <pattern> <label>
    n=$(grep -c "$2" "$TLOG" 2>/dev/null || true)
    if [ "$n" -eq "$1" ]; then echo "   OK   $3 ($n/$1)"; else echo "   FAIL $3 (got $n, want $1)"; r=1; fi
}
ck 4 "demo fault point hit" "appd fault point fired for all 4 triggers"
ck 3 "FAULT child=appd crash#[0-9]*: RESTART" "broker restarted appd under budget"
ck 1 "FAULT child=appd crash#4: QUARANTINE" "broker quarantined appd at crash#4"
ck 4 "booted on PD 'appd'" "appd init() re-ran (initial boot + 3 restarts)"
ticks_total=$(grep -c "timer tick #" "$TLOG" || true)
[ "${ticks_total:-0}" -ge 3 ] && echo "   OK   broker alive: $ticks_total timer ticks" || { echo "   FAIL broker tick lines missing"; r=1; }
ping_after=$(awk -F'[][]' '/\]\[broker\] FAULT child=appd crash#1/ {seen=1} seen && /\[.*ms\]\[appd-mk\] PING: OK/ {c++} END {print c+0}' "$TLOG")
[ "${ping_after:-0}" -ge 3 ] && echo "   OK   vault served the restarted appd ($ping_after PING OK lines post-fault)" || { echo "   FAIL restarted appd got no PING OK ($ping_after)"; r=1; }
tick_after=$(awk -F'[][]' '/\]\[broker\] FAULT child=appd crash#4/ {ms=$2; seen=1} seen && /timer tick #/ {split($2,a,"ms"); if (a[1]+0 > ms+0) c++} END {print c+0}' "$TLOG")
[ "${tick_after:-0}" -ge 1 ] && echo "   OK   broker ticking after quarantine ($tick_after ticks post-quarantine)" || { echo "   FAIL no broker tick after quarantine"; r=1; }

if [ "$r" -eq 0 ]; then echo "== CRASH CONTAINMENT DEMO GREEN =="; else echo "== DEMO FAILED (see $TLOG) =="; fi
exit $r
