#!/usr/bin/env bash
# repack_040.sh - rebuild ocasion-0.4.0.tar.gz from the current tree.
#
# 0.4.0 picks up the DRBG hardening work (PORT_NOTES §3 item 11 / §3 item 12):
# FIPS-style health tests around the entropy plane (startup KAT + run/
# repetition/APT noise tests + continuous keystream test), the KAT generator,
# the host unit tests, and the positive/negative boot transcripts.
#
# Include policy (PORT_NOTES §8): all sources, the vendored sDDF subset,
# the vendored liboqs cross-install (third_party/), every port ledger and
# boot log/pcap, the scripts/, plus the shipped Microkit artifacts
# (port/microkit/build/*.elf, ocasion.img, report.txt). Excluded as
# rebuildable: host obj//bin/, port build*.o, build*/viper, the
# release/benchmark build dirs, and the external tools/ symlink.
#
# Usage: scripts/repack_040.sh   (from anywhere; paths are tree-relative)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="$(dirname "$ROOT")"
NAME="ocasion-0.4.0.tar.gz"

cd "$OUT_DIR"
rm -f "$NAME"
tar czf "$NAME" \
    --exclude='ocasion/obj' \
    --exclude='ocasion/bin' \
    --exclude='ocasion/tools' \
    --exclude='ocasion/port/microkit/build-benchmark' \
    --exclude='ocasion/port/microkit/build-release' \
    --exclude='ocasion/port/microkit/build-verify' \
    --exclude='ocasion/port/microkit/build/*.o' \
    --exclude='ocasion/port/microkit/build/viper' \
    --exclude='*.sim.o' \
    ocasion/

echo "== repacked $NAME =="
tar tzf "$NAME" > "$OUT_DIR/.repack-list.$$"
trap 'rm -f "$OUT_DIR/.repack-list.$$"' EXIT
grep -c '' "$OUT_DIR/.repack-list.$$" | xargs echo "entries:"
ls -la --block-size=K "$NAME" | awk '{print "size:", $5}'
# sanity: the non-negotiables (grep the cached listing - a `tar | grep -q`
# pipeline under pipefail dies via SIGPIPE and false-negatives)
for must in \
    ocasion/port/microkit/build/ocasion.img \
    ocasion/port/microkit/build/broker.elf \
    ocasion/port/microkit/ocasion.system \
    ocasion/third_party/liboqs-aarch64-none-elf/lib/liboqs.a \
    ocasion/scripts/crash_demo.sh \
    ocasion/scripts/health_boot.sh \
    ocasion/scripts/gen_kat.c \
    ocasion/tests/test_ent_health.c \
    ocasion/port/microkit/boot-qemu-aarch64-health.log \
    ocasion/port/microkit/boot-qemu-aarch64-zerorng.log \
    ocasion/port/microkit/mk_entropy.h; do
    grep -qx "$must" "$OUT_DIR/.repack-list.$$" || { echo "MISSING from tarball: $must"; exit 1; }
done
for must_not in 'ocasion/bin/' 'ocasion/obj/' 'viper' '/tools/'; do
    grep -q "$must_not" "$OUT_DIR/.repack-list.$$" && { echo "LEAKED into tarball: $must_not"; exit 1; }
done
echo "== include policy verified =="
