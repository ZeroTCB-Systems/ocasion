/*
 * pd_eth_glue.c - glue between the vendored upstream sDDF virtio-net driver
 * (sddf/drivers/network/virtio/common/ethernet.c) and the Ocasion image.
 *
 * Upstream sDDF generates the two config objects below with the sdfgen
 * metaprogram into per-PD config sections. This build hand-fills them from
 * sddf_qemu_aarch64_plat.h instead (see PORT_NOTES.md). It also provides the
 * putchar/assert shims the driver needs when linked against Ocasion's
 * no-malloc shim libc (mk_libc.c), which has no stdio.
 */
#include <stdint.h>
#include <sddf/network/constants.h>
#include <sddf/network/config.h>
#include <sddf/resources/device.h>
#include <sddf/util/printf.h>
#include <microkit.h>
#include "sddf_qemu_aarch64_plat.h"

/* ---- .device_resources equivalent: regs + hw ring, 1 edge irq ---- */
device_resources_t device_resources = {
    .magic = { 's', 'D', 'D', 'F', 0x1, '\0' },
    .num_regions = 2,
    .num_irqs = 1,
    .regions = {
        [0] = {  /* virtio-mmio register block (uncached) */
            .region = { .vaddr = (void *)OC_NET_REGS_PADDR, .size = OC_NET_REGS_SIZE },
            .io_addr = OC_NET_REGS_PADDR,
        },
        [1] = {  /* hw ring buffer: virtqs + virtio-net headers (DMA) */
            .region = { .vaddr = (void *)OC_NET_HWRING_VADDR, .size = OC_NET_HWRING_SIZE },
            .io_addr = OC_NET_HWRING_PADDR,
        },
    },
    .irqs = { [0] = { .id = OC_NET_CH_IRQ } },
};

/* ---- .net_driver_config equivalent: rx/tx queue pairs + notify channels ---- */
net_driver_config_t config = {
    .magic = { 's', 'D', 'D', 'F', 0x5, '\0' },
    .virt_rx = {
        .free_queue   = { .vaddr = (void *)OC_NET_RXQ_FREE,   .size = OC_NET_QREGION_SIZE / 2 },
        .active_queue = { .vaddr = (void *)OC_NET_RXQ_ACTIVE, .size = OC_NET_QREGION_SIZE / 2 },
        .num_buffers  = OC_NET_NUM_BUFFERS,
        .id = OC_NET_CH_RX,
    },
    .virt_tx = {
        .free_queue   = { .vaddr = (void *)OC_NET_TXQ_FREE,   .size = OC_NET_QREGION_SIZE / 2 },
        .active_queue = { .vaddr = (void *)OC_NET_TXQ_ACTIVE, .size = OC_NET_QREGION_SIZE / 2 },
        .num_buffers  = OC_NET_NUM_BUFFERS,
        .id = OC_NET_CH_TX,
    },
};

/* ---- sDDF printf sink: the serial plane (mk_serial_eth.o provides
 * _putchar/_sddf_putchar) ----
 * The driver's sddf_dprintf diagnostics enqueue into this PD's serial client
 * tx ring like every other audit line; no kernel-debug-console dependency. */
/* __assert_fail comes from mk_libc.c (shared by every PD), which halts the PD
 * fail-closed; the driver therefore never keeps running after a failed
 * internal invariant. */
