#!/usr/bin/env bash
# health_boot.sh - DRBG hardening boot verification (ENTROPY_PORT.md §4/§10).
#
# Two boots of the same image:
#
#   1. positive - virtio-rng (rng-builtin): the vault's startup health tests
#      pass (KAT + run + repetition + APT over the first 4096 raw bytes) and
#      the continuous tests arm for steady state; everything downstream
#      (OQS selftest, rate windows, net plane) still runs on the
#      health-tested DRBG.
#   2. negative - OC_RNG_DEV=/dev/zero (rng-random backend): a stuck noise
#      source. The startup run test must catch it: ENTROPY FAIL-CLOSED
#      before any key material exists (zero oqs selftest lines).
#
# Transcripts: port/microkit/boot-qemu-aarch64-health.log (positive) and
# port/microkit/boot-qemu-aarch64-zerorng.log (negative).
#
# QEMU harness notes (PORT_NOTES §8): stdin detached (< /dev/null), bounded
# by timeout -k, same QEMU discovery contract as the other scripts.
set -u

HERE="$(cd "$(dirname "$0")/../port/microkit" && pwd)"
cd "$HERE"

IMG="${1:-build/ocasion.img}"
QROOT="${OC_QROOT:-$(cd "$HERE/../.." && pwd)/tools/qroot/qroot}"
if [ -z "${QEMU:-}" ] && [ -x "$QROOT/usr/bin/qemu-system-aarch64" ]; then
    export QEMU="$QROOT/usr/bin/qemu-system-aarch64"
    export QEMU_DATA="${QEMU_DATA:-$QROOT/usr/share/qemu}"
    export LD_LIBRARY_PATH="${LD_LIBRARY_PATH:-$QROOT/usr/lib/x86_64-linux-gnu:$QROOT/lib/x86_64-linux-gnu}"
fi
POS="boot-qemu-aarch64-health.log"
NEG="boot-qemu-aarch64-zerorng.log"
RUNSEC="${OC_RUNSEC:-26}"
RUNSEC_NEG="${OC_RUNSEC_NEG:-16}"
[ -f "$IMG" ] || { echo "no image at $IMG (build it first: make microkit)"; exit 1; }
[ -n "${QEMU:-}" ] || { echo "no qemu-system-aarch64 found"; exit 1; }

echo "== 1. positive boot (virtio-rng, health tests inline) =="
timeout -k 2 "$RUNSEC" ./run_qemu.sh "$IMG" < /dev/null > "$POS" 2>&1 || true

echo "== 2. negative boot (stuck source: rng-random,filename=/dev/zero) =="
OC_RNG_DEV=/dev/zero timeout -k 2 "$RUNSEC_NEG" ./run_qemu.sh "$IMG" < /dev/null > "$NEG" 2>&1 || true

r=0
ck() { # ck <log> <count> <pattern> <label>
    local n; n=$(grep -c "$3" "$1" 2>/dev/null || true); [ -n "$n" ] || n=0
    if [ "$n" -eq "$2" ]; then echo "   OK   $4 ($n/$2)"
    else echo "   FAIL $4 (got $n, want $2)"; r=1; fi
}
ckge() { # ckge <log> <min> <pattern> <label>
    local n; n=$(grep -c "$3" "$1" 2>/dev/null || true); [ -n "$n" ] || n=0
    if [ "$n" -ge "$2" ]; then echo "   OK   $4 ($n>=$2)"
    else echo "   FAIL $4 (got $n, want >=$2)"; r=1; fi
}
ckz() { # ckz <log> <pattern> <label>  - must be ABSENT
    local n; n=$(grep -c "$2" "$1" 2>/dev/null || true); [ -n "$n" ] || n=0
    if [ "$n" -eq 0 ]; then echo "   OK   $3 (absent)"; else echo "   FAIL $3 (found $n)"; r=1; fi
}

echo "== positive assertions ($POS) =="
ck "$POS" 1 "entropy posted: 65536 B"          "device plane: boot fill live"
ck "$POS" 1 "entropy health: startup OK"      "startup: KAT + run + rep + APT passed"
ck "$POS" 1 "ML-KEM-768 enc/dec PASS"          "downstream: ML-KEM on health-tested DRBG"
ck "$POS" 1 "ML-DSA-44 sign/verify PASS"       "downstream: ML-DSA on health-tested DRBG"
ck "$POS" 1 "entropy refill roundtrip: OK"     "driver roundtrip still OK"
ck "$POS" 1 "entropy health: continuous armed" "continuous tests armed"
ck "$POS" 1 "client registered: period=100ms"  "timer plane unaffected"
ck "$POS" 1 "rate windows: tick-driven"        "policy clock unaffected"
ck "$POS" 1 "rx ARP REPLY"                     "net plane unaffected"
ckge "$POS" 1 "DENY_RATE"                       "policy verdicts unaffected"

echo "== negative assertions ($NEG) =="
ck  "$NEG" 1 "entropy posted: 65536 B"         "device plane live (presents 64 KiB of zeros)"
ck  "$NEG" 1 "ENTROPY FAIL-CLOSED: startup:"   "startup health test caught the stuck source"
ck  "$NEG" 1 "vault halts"                     "vault fail-closed halt"
ckz "$NEG" "oqs selftest"                      "no keygen after health failure (halt precedes key material)"
ckz "$NEG" "KEM_ENCAP"                         "no vault ops served"

if [ "$r" -eq 0 ]; then echo "== DRBG HARDENING BOOT VERIFICATION GREEN =="
else echo "== VERIFICATION FAILED (see $POS / $NEG) =="; fi
exit $r
