#!/usr/bin/env bash
# verify_030_release.sh - the self-distribution verification (PORT_NOTES §8).
#
# 1. extract the release tarball to a clean root
# 2. host suite from the extracted tree (configure.sh regenerates the build
#    config; unit tests + BDD scenarios)
# 3. clean Microkit rebuild against FRESH SDK + cross-toolchain extractions
#    (byte-compare against the shipped image)
# 4. boot BOTH images (rebuilt + shipped) under QEMU and assert the 7
#    transcript markers
#
# Environment (defaults fit the vendored sandbox layout):
#   SDK_TGZ    Microkit SDK tarball        (deps/sdk/microkit-sdk-2.4.0.tar.gz)
#   TC_TGZ     aarch64-none-elf toolchain  (deps/arm-gnu-toolchain-*.tar.xz)
#   QEMU, QEMU_DATA, LD_LIBRARY_PATH      (vendored tools/qroot if present)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"      # the dev tree (ocasion/)
TGZ="$(dirname "$ROOT")/ocasion-0.3.0.tar.gz" # the release tarball

SDK_TGZ="${SDK_TGZ:-~/proj/deps/sdk/microkit-sdk-2.4.0.tar.gz}"
TC_TGZ="${TC_TGZ:-$(ls ~/proj/deps/arm-gnu-toolchain-*.tar.xz 2>/dev/null | head -1 || true)}"

# QEMU discovery (same contract as the other scripts)
QROOT="${OC_QROOT:-$ROOT/tools/qroot/qroot}"
if [ -z "${QEMU:-}" ] && [ -x "$QROOT/usr/bin/qemu-system-aarch64" ]; then
    export QEMU="$QROOT/usr/bin/qemu-system-aarch64"
    export QEMU_DATA="${QEMU_DATA:-$QROOT/usr/share/qemu}"
    export LD_LIBRARY_PATH="${LD_LIBRARY_PATH:-$QROOT/usr/lib/x86_64-linux-gnu:$QROOT/lib/x86_64-linux-gnu}"
fi
[ -n "${QEMU:-}" ] || QEMU="$(command -v qemu-system-aarch64 || true)"

WORK="${OC_VERIFY_DIR:-/tmp/rel-verify}"
rm -rf "$WORK"; mkdir -p "$WORK/tree"
PASS=0; FAIL=0
ok()  { echo "   OK   $1"; PASS=$((PASS+1)); }
bad() { echo "   FAIL $1"; FAIL=$((FAIL+1)); }

echo "== 1. extract tarball =="
tar xzf "$TGZ" -C "$WORK/tree" --strip-components=1
ok "extracted $(find "$WORK/tree" -type f | wc -l) files"

echo "== 2. host suite from the extracted tree =="
( cd "$WORK/tree" && ./configure.sh >/dev/null 2>&1 && make -s test >/tmp/rel-host.log 2>&1 ) \
    && ok "host suite: $(tail -1 /tmp/rel-host.log)" \
    || { bad "host suite failed (see /tmp/rel-host.log)"; }

echo "== 3. clean Microkit rebuild (fresh SDK + toolchain) =="
SDKD="$WORK/sdk"; TCD="$WORK/tc"
mkdir -p "$SDKD" "$TCD"
tar xzf "$SDK_TGZ" -C "$SDKD" >/dev/null 2>&1      # -> $SDKD/microkit-sdk-2.4.0
[ -n "${TC_TGZ:-}" ] && tar xJf "$TC_TGZ" -C "$TCD" >/dev/null 2>&1
CROSS="${CROSS:-$(find "$TCD" -name 'aarch64-none-elf-gcc' | head -1 | xargs -r dirname | xargs -r -I{} echo {}/aarch64-none-elf-)}"
MICSDK="$(find "$SDKD" -maxdepth 2 -name 'microkit-sdk-*' -type d | head -1)"
( cd "$WORK/tree/port/microkit" && \
  make clean >/dev/null 2>&1; \
  make -f Makefile MICROKIT_SDK="$MICSDK" CROSS="$CROSS" BUILD_DIR=build-verify >/tmp/rel-build.log 2>&1 ) \
    && ok "rebuild OK: $(stat -c%s "$WORK/tree/port/microkit/build-verify/ocasion.img") bytes" \
    || { bad "clean rebuild failed (see /tmp/rel-build.log)"; }

if [ -f "$WORK/tree/port/microkit/build-verify/ocasion.img" ]; then
    echo "== image hash equality =="
    H1=$(sha256sum "$WORK/tree/port/microkit/build-verify/ocasion.img" | cut -d' ' -f1)
    H2=$(sha256sum "$WORK/tree/port/microkit/build/ocasion.img" | cut -d' ' -f1)
    [ "$H1" = "$H2" ] && ok "shipped == rebuilt ($H1)" || bad "hash mismatch: $H1 vs $H2"
fi

echo "== 4. QEMU boots + transcript assertions =="
check_boot() { # check_boot <tree_dir> <img> <tag>
    local tdir="$1"; local img="$2"; local tag="$3"; local log="/tmp/rel-$tag.log"
    # the full harness: slirp NIC (bus.0) + virtio-rng (bus.1) - the entropy
    # and net markers below are the planes those devices back; a -nic none
    # boot would (correctly) fail closed and assert nothing.
    ( cd "$tdir/port/microkit" && timeout -k 2 40 ./run_qemu.sh "$img" \
        < /dev/null > "$log" 2>&1 ) || true
    local n=0
    grep -q  "entropy posted: 65536 B"       "$log" && n=$((n+1)) || true
    grep -q  "ML-KEM-768 enc/dec PASS"       "$log" && n=$((n+1)) || true
    grep -q  "ML-DSA-44 sign/verify PASS"    "$log" && n=$((n+1)) || true
    grep -q  "client registered: period=100ms" "$log" && n=$((n+1)) || true
    grep -q  "rate windows: tick-driven"     "$log" && n=$((n+1)) || true
    grep -q  "rx ARP REPLY"                  "$log" && n=$((n+1)) || true
    grep -q  "DENY_RATE"                     "$log" && n=$((n+1)) || true
    [ "$n" -eq 7 ] && ok "$tag: 7/7 markers" || bad "$tag: $n/7 markers (see $log)"
}
[ -n "${QEMU:-}" ] && [ -x "${QEMU:-}" ] && {
    check_boot "$WORK/tree" "$WORK/tree/port/microkit/build-verify/ocasion.img" boot-rebuilt
    check_boot "$WORK/tree" "$WORK/tree/port/microkit/build/ocasion.img" boot-shipped
} || bad "no qemu available for boot checks"

echo "== VERIFY $( [ $FAIL -eq 0 ] && echo GREEN || echo RED ) == ($PASS ok, $FAIL failed)"
[ $FAIL -eq 0 ]
