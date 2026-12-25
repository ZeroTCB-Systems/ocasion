#!/usr/bin/env bash
# configure.sh - probe the environment, write oc_config.mk for the Makefile.
# Usage: [LIBOQS_DIR=/path] ./configure.sh
set -u
cd "$(dirname "$0")"

LIBOQS_DIR="${LIBOQS_DIR:-}"
CC="${CC:-gcc}"

echo "== Ocasion configure =="

# --- C compiler ---
if ! command -v "$CC" >/dev/null 2>&1; then CC=cc; fi
echo "CC=$CC" | tee oc_config.mk.new

# --- clang (for libFuzzer builds) ---
CLANG="$(command -v clang || true)"
if [ -n "$CLANG" ] && "$CLANG" -fsanitize=fuzzer,address -x c -c /dev/null -o /dev/null 2>/dev/null; then
    echo "HAVE_LIBFUZZER=1" >> oc_config.mk.new
    echo "CLANG=$CLANG" >> oc_config.mk.new
    echo "fuzzer: libFuzzer available (clang)"
else
    echo "HAVE_LIBFUZZER=0" >> oc_config.mk.new
    echo "CLANG=" >> oc_config.mk.new
    echo "fuzzer: standalone mutation fuzzer will be used"
fi

# --- liboqs (ML-KEM-768 + Ed25519) ---
OQS=stub
OQS_CFLAGS=""
OQS_LIBS=""
if [ -n "$LIBOQS_DIR" ] && [ -d "$LIBOQS_DIR/include/oqs" ] && ls "$LIBOQS_DIR"/lib*/liboqs.a >/dev/null 2>&1; then
    OQS=oqs
    OQS_CFLAGS="-I$LIBOQS_DIR/include"
    OQS_LIBS="$(ls "$LIBOQS_DIR"/lib*/liboqs.a | head -1)"
elif pkg-config --exists oqs 2>/dev/null; then
    OQS=oqs
    OQS_CFLAGS="$(pkg-config --cflags oqs)"
    OQS_LIBS="$(pkg-config --libs oqs)"
elif [ -f /usr/include/oqs/oqs.h ] || [ -f /usr/local/include/oqs/oqs.h ]; then
    OQS=oqs
    OQS_LIBS="-loqs"
fi
echo "OC_CRYPTO=$OQS" >> oc_config.mk.new
echo "LIBOQS_CFLAGS=$OQS_CFLAGS" >> oc_config.mk.new
echo "LIBOQS_LIBS=$OQS_LIBS" >> oc_config.mk.new
echo "crypto backend: $OQS"

# --- TUN device ---
if [ -e /dev/net/tun ]; then
    echo "HAVE_TUN=1" >> oc_config.mk.new
    echo "tun: /dev/net/tun present (real-frame mode available as root)"
else
    echo "HAVE_TUN=0" >> oc_config.mk.new
    echo "tun: /dev/net/tun absent -> TUN code compiles, demo uses sim frames"
fi

mv -f oc_config.mk.new oc_config.mk
echo "== wrote oc_config.mk =="
