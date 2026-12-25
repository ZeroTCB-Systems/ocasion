#!/usr/bin/env bash
# run_qemu.sh - boot an Ocasion Microkit image under QEMU (qemu_virt_aarch64).
#
# Command per docs.microkit.org (Microkit 2.4 manual, qemu_virt_aarch64):
#   qemu-system-aarch64 -machine virt,virtualization=on -cpu cortex-a53 \
#     -nographic -serial mon:stdio -m size=2G \
#     -device loader,file=ocasion.img,addr=0x70000000,cpu-num=0
#
# Since the sDDF virtio-net driver PD, a NIC is attached: virtio-net-device
# on the first virtio-mmio bus (0x0a000000, SPI 16) with slirp user networking
# (guest 10.0.2.15, gateway 10.0.2.2; guest UDP to 10.0.2.2:7777 is forwarded
# to host 127.0.0.1:7777 for the egress demo - see host_udp_listen.py).
#
# Env overrides:
#   QEMU       qemu binary         (default qemu-system-aarch64)
#   QEMU_DATA  qemu -L data dir    (default empty; e.g. extracted qemu-system-data)
#   QEMU_MEM   guest memory        (default 2G)
#   OC_NO_NIC  set to 1 to boot without a NIC (netin sim-only behaviour)
set -euo pipefail

IMG="${1:?usage: run_qemu.sh <ocasion.img> [extra qemu args...]}"
shift || true

QEMU="${QEMU:-qemu-system-aarch64}"
QEMU_MEM="${QEMU_MEM:-2G}"

EXTRA=()
if [ -n "${QEMU_DATA:-}" ]; then
    EXTRA+=(-L "$QEMU_DATA")
fi

NIC=(-netdev "user,id=ocn0,restrict=off,hostfwd=udp:127.0.0.1:9001-10.0.2.15:7777" -device "virtio-net-device,netdev=ocn0,bus=virtio-mmio-bus.0" -global virtio-mmio.force-legacy=false)
if [ "${OC_NO_NIC:-0}" = "1" ]; then
    NIC=(-nic none)
fi

# Entropy plane (sDDF rng_driver PD): virtio-rng on the second virtio-mmio
# bus (0x0a000200, SPI 17 -> GIC INTID 49), QEMU rng-builtin backend (host
# getrandom). The vault's key material is drawn from this device through the
# rng_driver PD - see ENTROPY_PORT.md. force-legacy=false applies globally.
#
# OC_RNG_DEV: swap the backend to rng-random,filename=<dev> for the health
# test negative boot - OC_RNG_DEV=/dev/zero feeds a stuck (all-zero) noise
# source, which the vault's startup health tests must catch (fail closed).
# OC_NO_RNG=1: boot with NO virtio-rng device at all - the no-device negative
# (rng_driver reports DEVICE ERROR, the vault fails closed with a starved
# pool, boot-qemu-aarch64-norng.log).
RNG=(-device "virtio-rng-device,bus=virtio-mmio-bus.1")
if [ -n "${OC_RNG_DEV:-}" ]; then
    RNG=(-object "rng-random,filename=$OC_RNG_DEV,id=ocnrng0" \
         -device "virtio-rng-device,rng=ocnrng0,bus=virtio-mmio-bus.1")
fi
if [ "${OC_NO_RNG:-0}" = "1" ]; then
    RNG=()
fi

exec "$QEMU" \
    -machine virt,virtualization=on \
    -cpu cortex-a53 \
    -nographic \
    "${NIC[@]}" \
    "${RNG[@]}" \
    -serial mon:stdio \
    -m "size=$QEMU_MEM" \
    "${EXTRA[@]}" \
    -device "loader,file=$IMG,addr=0x70000000,cpu-num=0" \
    "$@"
