/*
 * pd_uart_glue.c - glue between the vendored upstream sDDF PL011 driver
 * (sddf/drivers/serial/uart/uart.c) and the Ocasion image.
 *
 * Upstream sDDF generates the two config objects below with the sdfgen
 * metaprogram into per-PD config sections. This build hand-fills them from
 * sddf_qemu_aarch64_plat.h instead (see PORT_NOTES.md). The shims provide
 * the printf sink the driver's sddf_printf/sddf_dprintf diagnostics take -
 * they land on the kernel debug console in the debug config and vanish in
 * release/benchmark (driver-internal diagnostics, not audit trail; the
 * AUDIT trail rides the clients' serial-plane queues, not this PD's own
 * prints).
 */
#include <stdint.h>
#include <stdbool.h>
#include <sddf/serial/config.h>
#include <sddf/serial/queue.h>
#include <sddf/resources/device.h>
#include <sddf/util/printf.h>
#include <microkit.h>
#include "sddf_qemu_aarch64_plat.h"

/* ---- .device_resources equivalent: PL011 regs, 1 level irq ---- */
device_resources_t device_resources = {
    .magic = { 's', 'D', 'D', 'F', 0x1, '\0' },
    .num_regions = 1,
    .num_irqs = 1,
    .regions = {
        [0] = {  /* PL011 register block (uncached) */
            .region = { .vaddr = (void *)OC_UART_REGS_PADDR, .size = OC_UART_REGS_SIZE },
            .io_addr = OC_UART_REGS_PADDR,
        },
    },
    .irqs = { [0] = { .id = OC_UART_CH_IRQ } },
};

/* ---- .serial_driver_config equivalent: tx-only, baud 115200 ----
 * rx stays disabled: the image consumes no console input (QEMU harness
 * feeds /dev/null). serial_virt is the single tx client (ch1). */
serial_driver_config_t config = {
    .magic = { 's', 'D', 'D', 'F', 0x3, '\0' },
    .rx = { 0 },
    .tx = {
        .queue = { .vaddr = (void *)OC_UART_TXQ_VADDR, .size = OC_UART_TXQ_SIZE },
        .data  = { .vaddr = (void *)OC_UART_TXDATA_VADDR, .size = OC_UART_TXDATA_SIZE },
        .id    = OC_UART_CH_VIRT,
    },
    .default_baud = 115200,
    .rx_enabled = false,
};

/* ---- sDDF printf sink ----
 * _sddf_putchar comes from mk_serial_infra.o (kernel debug console in the
 * debug config) - the PL011 driver PD does not print through its own plane. */
/* __assert_fail comes from mk_libc.c (shared by every PD), which halts the
 * PD fail-closed. */
