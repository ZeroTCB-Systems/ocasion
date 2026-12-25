#!/usr/bin/env bash
# build.sh - thin wrapper: MICROKIT_SDK=/path/to/sdk ./build.sh [make targets]
# Real build lives in the Makefile (per-PD cross-compile + microkit tool).
set -euo pipefail
cd "$(dirname "$0")"
if [ -z "${MICROKIT_SDK:-}" ]; then
    echo "error: MICROKIT_SDK not set (Microkit SDK 2.x, e.g. /opt/microkit-sdk-2.4.0)" >&2
    exit 1
fi
exec make -f Makefile "$@"
