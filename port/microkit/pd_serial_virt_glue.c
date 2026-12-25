/*
 * pd_serial_virt_glue.c - glue between the vendored upstream sDDF serial tx
 * virtualiser (sddf/components/serial/virt_tx.c) and the Ocasion image.
 *
 * Upstream sDDF generates this config object with the sdfgen metaprogram
 * into a per-PD config section. This build hand-fills it from
 * sddf_qemu_aarch64_plat.h instead (see PORT_NOTES.md).
 *
 * Client order MUST match the plat header (OC_SER_CLI_*) and the channel
 * declarations in ocasion.system: index i == serial_virt-local channel id
 * == the conn.id below. Every client is tx-only; colour and rx passthrough
 * are off - the transcript must stay byte-comparable with the debug config
 * (the BDD suite greps it; ANSI colour codes would break marker matching).
 */
#include <stdint.h>
#include <stdbool.h>
#include <sddf/serial/config.h>
#include <sddf/serial/queue.h>
#include <sddf/util/printf.h>
#include <microkit.h>
#include "sddf_qemu_aarch64_plat.h"

/* ---- .serial_virt_tx_config equivalent ---- */
serial_virt_tx_config_t config = {
    .magic = { 's', 'D', 'D', 'F', 0x3, '\0' },
    .driver = {
        .queue = { .vaddr = (void *)OC_UART_TXQ_VADDR, .size = OC_UART_TXQ_SIZE },
        .data  = { .vaddr = (void *)OC_UART_TXDATA_VADDR, .size = OC_UART_TXDATA_SIZE },
        .id    = OC_VIRT_CH_DRIVER,
    },
    .clients = {
        [OC_SER_CLI_APPD] = {
            .conn = { .queue = { .vaddr = (void *)(OC_SER_VIRT_Q_BASE + OC_SER_CLI_APPD * OC_SER_VIRT_Q_STRIDE),
                                 .size = OC_SER_CLI_Q_SIZE },
                      .data  = { .vaddr = (void *)(OC_SER_VIRT_D_BASE + OC_SER_CLI_APPD * OC_SER_VIRT_D_STRIDE),
                                 .size = OC_SER_CLI_D_SIZE },
                      .id    = OC_SER_CLI_APPD },
            .name = "appd",
        },
        [OC_SER_CLI_VAULT] = {
            .conn = { .queue = { .vaddr = (void *)(OC_SER_VIRT_Q_BASE + OC_SER_CLI_VAULT * OC_SER_VIRT_Q_STRIDE),
                                 .size = OC_SER_CLI_Q_SIZE },
                      .data  = { .vaddr = (void *)(OC_SER_VIRT_D_BASE + OC_SER_CLI_VAULT * OC_SER_VIRT_D_STRIDE),
                                 .size = OC_SER_CLI_D_SIZE },
                      .id    = OC_SER_CLI_VAULT },
            .name = "vault",
        },
        [OC_SER_CLI_NETIN] = {
            .conn = { .queue = { .vaddr = (void *)(OC_SER_VIRT_Q_BASE + OC_SER_CLI_NETIN * OC_SER_VIRT_Q_STRIDE),
                                 .size = OC_SER_CLI_Q_SIZE },
                      .data  = { .vaddr = (void *)(OC_SER_VIRT_D_BASE + OC_SER_CLI_NETIN * OC_SER_VIRT_D_STRIDE),
                                 .size = OC_SER_CLI_D_SIZE },
                      .id    = OC_SER_CLI_NETIN },
            .name = "netin",
        },
        [OC_SER_CLI_DATAPLANE] = {
            .conn = { .queue = { .vaddr = (void *)(OC_SER_VIRT_Q_BASE + OC_SER_CLI_DATAPLANE * OC_SER_VIRT_Q_STRIDE),
                                 .size = OC_SER_CLI_Q_SIZE },
                      .data  = { .vaddr = (void *)(OC_SER_VIRT_D_BASE + OC_SER_CLI_DATAPLANE * OC_SER_VIRT_D_STRIDE),
                                 .size = OC_SER_CLI_D_SIZE },
                      .id    = OC_SER_CLI_DATAPLANE },
            .name = "dataplane",
        },
        [OC_SER_CLI_BROKER] = {
            .conn = { .queue = { .vaddr = (void *)(OC_SER_VIRT_Q_BASE + OC_SER_CLI_BROKER * OC_SER_VIRT_Q_STRIDE),
                                 .size = OC_SER_CLI_Q_SIZE },
                      .data  = { .vaddr = (void *)(OC_SER_VIRT_D_BASE + OC_SER_CLI_BROKER * OC_SER_VIRT_D_STRIDE),
                                 .size = OC_SER_CLI_D_SIZE },
                      .id    = OC_SER_CLI_BROKER },
            .name = "broker",
        },
        [OC_SER_CLI_ETH] = {
            .conn = { .queue = { .vaddr = (void *)(OC_SER_VIRT_Q_BASE + OC_SER_CLI_ETH * OC_SER_VIRT_Q_STRIDE),
                                 .size = OC_SER_CLI_Q_SIZE },
                      .data  = { .vaddr = (void *)(OC_SER_VIRT_D_BASE + OC_SER_CLI_ETH * OC_SER_VIRT_D_STRIDE),
                                 .size = OC_SER_CLI_D_SIZE },
                      .id    = OC_SER_CLI_ETH },
            .name = "eth_driver",
        },
        [OC_SER_CLI_TIMERDRV] = {
            .conn = { .queue = { .vaddr = (void *)(OC_SER_VIRT_Q_BASE + OC_SER_CLI_TIMERDRV * OC_SER_VIRT_Q_STRIDE),
                                 .size = OC_SER_CLI_Q_SIZE },
                      .data  = { .vaddr = (void *)(OC_SER_VIRT_D_BASE + OC_SER_CLI_TIMERDRV * OC_SER_VIRT_D_STRIDE),
                                 .size = OC_SER_CLI_D_SIZE },
                      .id    = OC_SER_CLI_TIMERDRV },
            .name = "timer_driver",
        },
        [OC_SER_CLI_TIMERSRV] = {
            .conn = { .queue = { .vaddr = (void *)(OC_SER_VIRT_Q_BASE + OC_SER_CLI_TIMERSRV * OC_SER_VIRT_Q_STRIDE),
                                 .size = OC_SER_CLI_Q_SIZE },
                      .data  = { .vaddr = (void *)(OC_SER_VIRT_D_BASE + OC_SER_CLI_TIMERSRV * OC_SER_VIRT_D_STRIDE),
                                 .size = OC_SER_CLI_D_SIZE },
                      .id    = OC_SER_CLI_TIMERSRV },
            .name = "timer_server",
        },
        [OC_SER_CLI_RNG] = {
            .conn = { .queue = { .vaddr = (void *)(OC_SER_VIRT_Q_BASE + OC_SER_CLI_RNG * OC_SER_VIRT_Q_STRIDE),
                                 .size = OC_SER_CLI_Q_SIZE },
                      .data  = { .vaddr = (void *)(OC_SER_VIRT_D_BASE + OC_SER_CLI_RNG * OC_SER_VIRT_D_STRIDE),
                                 .size = OC_SER_CLI_D_SIZE },
                      .id    = OC_SER_CLI_RNG },
            .name = "rng_driver",
        },
        [OC_SER_CLI_COPY] = {
            .conn = { .queue = { .vaddr = (void *)(OC_SER_VIRT_Q_BASE + OC_SER_CLI_COPY * OC_SER_VIRT_Q_STRIDE),
                                 .size = OC_SER_CLI_Q_SIZE },
                      .data  = { .vaddr = (void *)(OC_SER_VIRT_D_BASE + OC_SER_CLI_COPY * OC_SER_VIRT_D_STRIDE),
                                 .size = OC_SER_CLI_D_SIZE },
                      .id    = OC_SER_CLI_COPY + 1 },   /* serial_virt ch10; array
                                                            * index must stay dense,
                                                            * ch9 = uart_driver */
            .name = "netcopy",
        },
        [OC_SER_CLI_TAP] = {
            .conn = { .queue = { .vaddr = (void *)(OC_SER_VIRT_Q_BASE + OC_SER_CLI_TAP * OC_SER_VIRT_Q_STRIDE),
                                 .size = OC_SER_CLI_Q_SIZE },
                      .data  = { .vaddr = (void *)(OC_SER_VIRT_D_BASE + OC_SER_CLI_TAP * OC_SER_VIRT_D_STRIDE),
                                 .size = OC_SER_CLI_D_SIZE },
                      .id    = OC_SER_CLI_TAP + 1 },     /* serial_virt ch11 */
            .name = "nettap",
        },
    },
    .num_clients = OC_SER_NUM_CLIENTS,
    .begin_str = { 0 },
    .enable_colour = false,
    .enable_rx = false,
};

/* ---- sDDF printf sink ----
 * _sddf_putchar comes from mk_serial_infra.o (kernel debug console in the
 * debug config) - the virtualiser does not print through its own plane. */
