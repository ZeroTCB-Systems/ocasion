#!/usr/bin/env bash
# differential_boot.sh - boot the shipped Microkit image fresh under QEMU and
# run the host/target differential BDD suite on the fresh transcript
# (PORT_NOTES §10). Proves the spec suite guards the CURRENT image, not just
# the archived transcripts.
#
# Usage: scripts/differential_boot.sh [image]   (default: shipped build img)
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PORT="$ROOT/port/microkit"
IMG="${1:-$PORT/build/ocasion.img}"
FRESH="$PORT/boot-qemu-aarch64-differential.log"
NEG="$PORT/boot-qemu-aarch64-norng.log"
RUNSEC="${OC_RUNSEC:-30}"

[ -f "$IMG" ] || { echo "no image: $IMG"; exit 1; }
[ -x "$ROOT/bin/bdd_qemu" ] || { echo "build the host suite first: make -C $ROOT test"; exit 1; }

# QEMU discovery (same contract as crash_demo.sh)
QROOT="${OC_QROOT:-$ROOT/tools/qroot/qroot}"
if [ -z "${QEMU:-}" ] && [ -x "$QROOT/usr/bin/qemu-system-aarch64" ]; then
    export QEMU="$QROOT/usr/bin/qemu-system-aarch64"
    export QEMU_DATA="${QEMU_DATA:-$QROOT/usr/share/qemu}"
    export LD_LIBRARY_PATH="${LD_LIBRARY_PATH:-$QROOT/usr/lib/x86_64-linux-gnu:$QROOT/lib/x86_64-linux-gnu}"
fi

cd "$PORT"
rm -f "$FRESH"
timeout -k 2 "$RUNSEC" ./run_qemu.sh "$IMG" < /dev/null > "$FRESH" 2>&1 || true

echo "== differential boot: $FRESH =="
grep -c '' "$FRESH" | xargs echo "  captured lines:"
cd "$ROOT"
./bin/bdd_qemu "$FRESH" "$NEG"
