#!/usr/bin/env bash
# config_audit.sh - build the debug/release/benchmark SDK configs and audit
# their image sizes (Phase 5, Task 5.2). Closes the missing helper noted in
# PORT_NOTES §11. Needs MICROKIT_SDK + an aarch64 freestanding cross gcc.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MK="$ROOT/port/microkit"
SDK="${MICROKIT_SDK:-~/sel4-microkit-sdk}"
CROSS="${CROSS:-}"
if [ -z "$CROSS" ]; then
    C=$(command -v aarch64-none-elf-gcc 2>/dev/null || true)
    [ -n "$C" ] && CROSS="$(dirname "$C")/aarch64-none-elf-"
fi

if [ ! -d "$SDK" ] || [ -z "$CROSS" ] || [ ! -x "${CROSS}gcc" ]; then
    echo "config_audit: no freestanding cross toolchain (CROSS=$CROSS) - audit only existing build dirs" >&2
    BUILD=0
else
    BUILD=1
fi

echo "config           ocasion.img   (bytes)"
printf "%-16s %s\n" "config" "ocasion.img"
for cfg in debug release benchmark; do
    BD="build"
    [ "$cfg" = "release" ] && BD="build-release"
    [ "$cfg" = "benchmark" ] && BD="build-benchmark"
    if [ "$BUILD" = "1" ]; then
        CB=""; [ "$cfg" = "debug" ] && CB="debug"
        ( cd "$MK" && make -f Makefile MICROKIT_SDK="$SDK" CROSS="$CROSS" \
            MICROKIT_CONFIG="$cfg" BUILD_DIR="$BD" >/tmp/cfg-$cfg.log 2>&1 ) \
            || { echo "  $cfg: BUILD FAILED (see /tmp/cfg-$cfg.log)"; continue; }
    fi
    img="$MK/$BD/ocasion.img"
    if [ -f "$img" ]; then
        printf "%-16s %s\n" "$cfg" "$(stat -c%s "$img")"
    else
        printf "%-16s %s\n" "$cfg" "MISSING"
    fi
done
echo "note: release < debug (debug console/kernel payload removed); benchmark = release + seL4 benchmark hooks."