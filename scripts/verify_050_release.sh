#!/usr/bin/env bash
# verify_050_release.sh - the self-distribution verification (PORT_NOTES §3
# item 13 / §8 recipe, re-cut for 0.5.0).
#
# 1. extract the release tarball to a clean root
# 2. host suite from the extracted tree (configure.sh regenerates the build
#    config; unit tests incl. test_ent_health + the 11 BDD scenarios incl.
#    the multi-client fan-out scenario)
# 3. clean Microkit rebuild against FRESH SDK + cross-toolchain extractions
#    (byte-compare against the shipped image)
# 4. boot BOTH images (rebuilt + shipped) under QEMU and assert the 12
#    transcript markers (the 9 baseline markers + the three net fan-out
#    markers introduced by PORT_NOTES §13), then one NEGATIVE boot of the
#    rebuilt image against a stuck noise source (/dev/zero) asserting
#    fail-closed.
#
# Environment (defaults fit the vendored sandbox layout):
#   SDK_TGZ    Microkit SDK tarball        (tools/microkit-sdk.tar.gz)
#   TC_TGZ     aarch64-none-elf toolchain  (tools/tc-aarch64.tar.xz)
#   QEMU, QEMU_DATA, LD_LIBRARY_PATH      (vendored tools/qroot if present)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"      # the dev tree (ocasion/)
TGZ="$(dirname "$ROOT")/ocasion-0.5.0.tar.gz" # the release tarball

SDK_TGZ="${SDK_TGZ:-~/proj/tools/microkit-sdk.tar.gz}"
TC_TGZ="${TC_TGZ:-$(ls ~/proj/tools/arm-gnu-toolchain-*.tar.xz 2>/dev/null | head -1 || true)}"

# QEMU discovery (same contract as the other scripts): OC_QROOT wins, then
# the vendored tools/qroot, then the sandbox deps/qroot closure.
QROOT="${OC_QROOT:-~/proj/tools/qroot}"
if [ ! -x "$QROOT/usr/bin/qemu-system-aarch64" ] || ! LD_LIBRARY_PATH="$QROOT/usr/lib/x86_64-linux-gnu:$QROOT/lib/x86_64-linux-gnu" "$QROOT/usr/bin/qemu-system-aarch64" --version >/dev/null 2>&1; then
    QROOT="~/proj/deps/qroot"
fi
if [ -z "${QEMU:-}" ] && [ -x "$QROOT/usr/bin/qemu-system-aarch64" ]; then
    export QEMU="$QROOT/usr/bin/qemu-system-aarch64"
    export QEMU_DATA="${QEMU_DATA:-$QROOT/usr/share/qemu}"
    # prepend, never replace: a pre-set LD_LIBRARY_PATH must not shadow the
    # qroot closure (the libcapstone lesson)
    export LD_LIBRARY_PATH="$QROOT/usr/lib/x86_64-linux-gnu:$QROOT/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
if [ -z "${QEMU:-}" ] && [ -x "$ROOT/tools/qroot/qroot/usr/bin/qemu-system-aarch64" ]; then
    export QEMU="$ROOT/tools/qroot/qroot/usr/bin/qemu-system-aarch64"
    export QEMU_DATA="${QEMU_DATA:-$ROOT/tools/qroot/qroot/usr/share/qemu}"
    export LD_LIBRARY_PATH="${LD_LIBRARY_PATH:-$ROOT/tools/qroot/qroot/usr/lib/x86_64-linux-gnu:$ROOT/tools/qroot/qroot/lib/x86_64-linux-gnu}"
fi
[ -n "${QEMU:-}" ] || QEMU="$(command -v qemu-system-aarch64 || true)"

WORK="${OC_VERIFY_DIR:-/tmp/rel-verify-050}"
rm -rf "$WORK"; mkdir -p "$WORK/tree"
PASS=0; FAIL=0
ok()  { echo "   OK   $1"; PASS=$((PASS+1)); }
bad() { echo "   FAIL $1"; FAIL=$((FAIL+1)); }

echo "== 1. extract tarball =="
tar xzf "$TGZ" -C "$WORK/tree" --strip-components=1
ok "extracted $(find "$WORK/tree" -type f | wc -l) files"

echo "== 2. host suite from the extracted tree =="
( cd "$WORK/tree" && ./configure.sh >/dev/null 2>&1 && make -s test >/tmp/rel-host.log 2>&1 ) \
    && ok "host suite: $(tail -1 /tmp/rel-host.log) + $(grep -o '[0-9]* scenarios, 0 failed' /tmp/rel-host.log | tail -1)" \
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
    grep -q  "entropy posted: 65536 B"          "$log" && n=$((n+1)) || true
    grep -q  "entropy health: startup OK"       "$log" && n=$((n+1)) || true
    grep -q  "entropy health: continuous armed" "$log" && n=$((n+1)) || true
    grep -q  "ML-KEM-768 enc/dec PASS"          "$log" && n=$((n+1)) || true
    grep -q  "ML-DSA-44 sign/verify PASS"       "$log" && n=$((n+1)) || true
    grep -q  "client registered: period=100ms"  "$log" && n=$((n+1)) || true
    grep -q  "rate windows: tick-driven"        "$log" && n=$((n+1)) || true
    grep -q  "rx ARP REPLY"                     "$log" && n=$((n+1)) || true
    grep -q  "DENY_RATE"                        "$log" && n=$((n+1)) || true
    grep -q  "copy component up"                "$log" && n=$((n+1)) || true
    grep -q  "mirror client armed"              "$log" && n=$((n+1)) || true
    grep -q  "mirror #1"                        "$log" && n=$((n+1)) || true
    [ "$n" -eq 12 ] && ok "$tag: 12/12 markers" || bad "$tag: $n/12 markers (see $log)"
}
# negative boot: stuck noise source -> startup run test must halt the vault
# BEFORE any key material exists (no oqs selftest, no vault ops).
neg_boot() { # neg_boot <tree_dir> <img> <tag>
    local tdir="$1"; local img="$2"; local tag="$3"; local log="/tmp/rel-$tag.log"
    ( cd "$tdir/port/microkit" && OC_RNG_DEV=/dev/zero timeout -k 2 20 \
        ./run_qemu.sh "$img" < /dev/null > "$log" 2>&1 ) || true
    local n=0
    grep -q "entropy posted: 65536 B"        "$log" && n=$((n+1)) || true
    grep -q "ENTROPY FAIL-CLOSED: startup:"  "$log" && n=$((n+1)) || true
    grep -q "vault halts"                    "$log" && n=$((n+1)) || true
    ! grep -q "oqs selftest"                 "$log" && n=$((n+1)) || true
    ! grep -q "KEM_ENCAP"                    "$log" && n=$((n+1)) || true
    [ "$n" -eq 5 ] && ok "$tag: 5/5 fail-closed assertions" \
                   || bad "$tag: $n/5 fail-closed assertions (see $log)"
}
[ -n "${QEMU:-}" ] && [ -x "${QEMU:-}" ] && {
    check_boot "$WORK/tree" "$WORK/tree/port/microkit/build-verify/ocasion.img" boot-rebuilt
    check_boot "$WORK/tree" "$WORK/tree/port/microkit/build/ocasion.img" boot-shipped
    neg_boot  "$WORK/tree" "$WORK/tree/port/microkit/build-verify/ocasion.img" boot-neg-rebuilt
} || bad "no qemu available for boot checks"

echo "== VERIFY $( [ $FAIL -eq 0 ] && echo GREEN || echo RED ) == ($PASS ok, $FAIL failed)"
[ $FAIL -eq 0 ]
