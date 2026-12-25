#!/usr/bin/env bash
# repack_050.sh - rebuild ocasion-0.5.0.tar.gz from the current tree.
#
# 0.5.0 picks up the net-plane fan-out work (PORT_NOTES §3 item 8 / §13):
# the upstream sDDF rx copy component (`netcopy` PD, the eth_driver's single
# client that owns the DMA buffers) and the rx-only mirror client (`nettap`
# PD) - the image is now 13 PDs, clients have per-client private memory,
# and the BDD suite grew the multi-client fan-out scenario (11 scenarios).
# Also ships the honesty cleanups found while rebuilding: the undocumented
# [VPROBE]/[DPROBE] debug prints are gone and the documented VENDOR patch 4
# (silent serial back-notify swallow) is back in the vendored driver, plus
# the re-captured fanout/norng/health/crash transcripts and the OC_NO_RNG
# run_qemu.sh switch.
#
# Include policy (PORT_NOTES §8): all sources, the vendored sDDF subset,
# the vendored liboqs cross-install (third_party/), every port ledger and
# boot log/pcap, the scripts/, plus the shipped Microkit artifacts
# (port/microkit/build/*.elf, ocasion.img, report.txt). Excluded as
# rebuildable: host obj//bin/, port build*.o, build*/viper, the
# release/benchmark build dirs, the external tools/ symlink, and the
# generated oc_config.mk (./configure.sh writes it; the verify recipe
# runs configure.sh first, so shipping it would only pin a dev-tree
# backend choice into the release).
#
# Usage: scripts/repack_050.sh   (from anywhere; paths are tree-relative)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="$(dirname "$ROOT")"
NAME="ocasion-0.5.0.tar.gz"

cd "$OUT_DIR"
rm -f "$NAME"
tar czf "$NAME" \
    --exclude='ocasion/obj' \
    --exclude='ocasion/bin' \
    --exclude='ocasion/tools' \
    --exclude='ocasion/oc_config.mk' \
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
    ocasion/port/microkit/build/netcopy.elf \
    ocasion/port/microkit/build/nettap.elf \
    ocasion/port/microkit/ocasion.system \
    ocasion/port/microkit/pd_netcopy_mk.c \
    ocasion/port/microkit/pd_nettap_mk.c \
    ocasion/port/microkit/boot-qemu-aarch64-fanout.log \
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
for must_not in 'ocasion/bin/' 'ocasion/obj/' 'viper' '/tools/' 'oc_config.mk'; do
    grep -q "$must_not" "$OUT_DIR/.repack-list.$$" && { echo "LEAKED into tarball: $must_not"; exit 1; }
done
echo "== include policy verified =="
