#!/usr/bin/env bash
# build_liboqs_cross.sh (in-tree copy) - cross-compile liboqs 0.12.0 for
# aarch64-none-elf (freestanding, Microkit vault PD).
#
# The canonical copy used in this workspace lives at scripts/build_liboqs_cross.sh
# next to deps/{liboqs,aarch64-none-elf.cmake}; this copy is identical except
# that every path is an environment override so the release tree reproduces
# elsewhere. Output: <OQS_BUILD>/liboqs.a + <OQS_INSTALL>/{include,lib}.
#
# Required inputs:
#   OQS_SRC       liboqs source tree (tested: 0.12.0)
#   OQS_TOOLCHAIN aarch64-none-elf.cmake (sibling file in this directory)
#   CROSS_BIN     bin/ of an aarch64 freestanding-capable GCC (tested: GCC
#                 13.3.0 used as a bare-metal code generator, binutils 2.41)
#
# Options chosen (rationale in ../../port/microkit/LIBOQS_PORT.md):
#   OQS_MINIMAL_BUILD="KEM_ml_kem_768;SIG_ml_dsa_44"  -> only ML-KEM-768 + ML-DSA-44
#   OQS_USE_OPENSSL=OFF     no OpenSSL (freestanding)
#   OQS_EMBEDDED_BUILD=ON   liboqs embedded mode: no pthreads; the system RNG
#                           path fails closed (fprintf+exit) unless the
#                           application installs OQS_randombytes_custom_algorithm
#   OQS_DIST_BUILD=OFF + OQS_OPT_TARGET=generic  portable PQClean C, no ISA dispatch
#   OQS_BUILD_ONLY_LIB=ON   static archive only
#   NDEBUG                  assert() compiled out (archive stays free of
#                           __assert_fail refs)
set -euo pipefail

OQS_SRC="${OQS_SRC:?set OQS_SRC to the liboqs source tree}"
OQS_TOOLCHAIN="${OQS_TOOLCHAIN:-$(cd "$(dirname "$0")" && pwd)/aarch64-none-elf.cmake}"
CROSS_BIN="${CROSS_BIN:?set CROSS_BIN to the cross toolchain bin/ dir}"
OQS_BUILD="${OQS_BUILD:-$(cd "$(dirname "$0")" && pwd)/build-aarch64-none-elf}"
OQS_INSTALL="${OQS_INSTALL:-$(cd "$(dirname "$0")" && pwd)/install-aarch64-none-elf}"
CMAKE_BIN="${CMAKE_BIN:-cmake}"

# sanity: the cross compiler must exist
[ -x "$CROSS_BIN/aarch64-linux-gcc" ] || [ -x "$CROSS_BIN/aarch64-none-elf-gcc" ] || {
    echo "error: no aarch64 gcc under $CROSS_BIN" >&2; exit 1
}

rm -rf "$OQS_BUILD" "$OQS_INSTALL"

"$CMAKE_BIN" -S "$OQS_SRC" -B "$OQS_BUILD" \
  -DCMAKE_TOOLCHAIN_FILE="$OQS_TOOLCHAIN" \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=OFF \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_EMBEDDED_BUILD=ON \
  -DOQS_USE_OPENSSL=OFF \
  -DOQS_DIST_BUILD=OFF \
  -DOQS_OPT_TARGET=generic \
  -DOQS_MINIMAL_BUILD="KEM_ml_kem_768;SIG_ml_dsa_44" \
  -DCMAKE_INSTALL_PREFIX="$OQS_INSTALL"

"$CMAKE_BIN" --build "$OQS_BUILD" -j"$(nproc)"
"$CMAKE_BIN" --install "$OQS_BUILD"

NM=$(ls "$CROSS_BIN"/aarch64-*-nm 2>/dev/null | head -1)

echo "=== enabled algorithms (oqsconfig.h) ==="
rg -n '^#define OQS_ENABLE_(KEM|SIG)' "$OQS_BUILD/include/oqs/oqsconfig.h"

echo "=== archive ==="
ls -la "$OQS_INSTALL/lib/liboqs.a"

echo "=== true external symbols required from the PD shim libc ==="
# nm(1) on the whole archive prints per-member sections; collect U vs T/D/W
# and diff. Pitfall: multiple members share basenames (poly.c.obj appears in
# both the ML-KEM and ML-DSA clean dirs), so never extract per-name.
python3 - "$OQS_INSTALL/lib/liboqs.a" "$NM" <<'EOF'
import re, subprocess, sys
archive, nm = sys.argv[1], sys.argv[2]
out = subprocess.run([nm, archive], capture_output=True, text=True).stdout
defined, undef = set(), set()
for line in out.splitlines():
    m = re.match(r"^\s*(?:[0-9A-Fa-f]+)?\s+([A-Za-z])\s+(\S+)$", line)
    if not m:
        continue
    letter, sym = m.group(1), m.group(2)
    if letter in "Uu": undef.add(sym)
    elif letter in "TtWwDdRr": defined.add(sym)
for s in sorted(undef - defined):
    print("  ", s)
EOF

echo CROSS_BUILD_OK
