/*
 * mk_serial.c - sDDF serial-plane client backend (Ocasion Microkit build).
 *
 * Per-client object (one per printing PD, see the Makefile): hand-fills
 * the serial_client_config_t the same way pd_eth_glue.c hand-fills the net
 * driver config (no sdfgen metaprogram in this build, PORT_NOTES.md).
 *
 * Two paths live here:
 *
 *   TOP-LEVEL PDs (broker, eth_driver, timer_driver, timer_server,
 *   rng_driver): oc_log_emit() == oc_serial_puts() -> _sddf_putchar() ->
 *   tx ring -> serial_virt -> uart_driver -> PL011. Top-level -> top-level
 *   notifications are proven in every SDK config (the virt<->driver pair
 *   rode exactly this path).
 *
 *   BROKER-CHILD PDs (appd, vault, netin, dataplane; -DOC_LOG_RELAY):
 *   oc_log_emit() ships the formatted line to the broker over the PD's
 *   EXISTING policy-plane ring (OC_OP_LOG) + the existing notify to the
 *   broker - both proven in every SDK config (the whole frame pipeline
 *   rides them). The broker intercepts OC_OP_LOG before policy and writes
 *   the line through its own serial client. Rationale: child -> new-channel
 *   notify() was measured silently dropped on release/benchmark kernels
 *   while child -> broker ring traffic demonstrably flows (PORT_NOTES §12);
 *   the relay removes the serial channel from the children's critical path
 *   entirely. The children's direct serial rings stay mapped (dormant).
 *
 * LAZY INITIALISATION, deliberately: both backends initialise at the FIRST
 * line, not at PD boot. Some PDs print through _sddf_putchar before their
 * first oc_log call (eth_driver's DEBUG_DRIVER virtio feature dumps fire
 * inside the vendored driver's init()), and an eagerly-uninitialised handle
 * is a NULL deref - the fault that motivated this shape. The queue regions
 * and the broker region are loader-mapped before any PD code runs, so the
 * first byte is safe wherever it comes from.
 *
 * If a ring is full the line is DROPPED, never spun on and never delayed
 * past the PD's own work (a wedged console cannot wedge a policy PD; the
 * 16 KiB per-client FIFO is ~64 full oc_log lines of slack and serial_virt
 * drains on every notify).
 */
#include "mk_serial.h"

#ifdef oc_SERIAL_CLIENT

#include <stdint.h>
#include <sddf/serial/config.h>
#include <sddf/serial/queue.h>
#include <microkit.h>
#include "mk_common.h"
#include "sddf_qemu_aarch64_plat.h"

/* .serial_client_config equivalent: tx-only client (rx side all zero,
 * the image consumes no console input) */
serial_client_config_t serial_client_cfg = {
    .magic = { 's', 'D', 'D', 'F', 0x3, '\0' },
    .rx = { 0 },
    .tx = {
        .queue = { .vaddr = (void *)OC_SER_CLI_Q_VADDR, .size = OC_SER_CLI_Q_SIZE },
        .data  = { .vaddr = (void *)OC_SER_CLI_D_VADDR, .size = OC_SER_CLI_D_SIZE },
        .id    = OC_SERIAL_TX_CH,
    },
};

static serial_queue_handle_t tx_qh;
static uint32_t local_tail;
static int oc_serial_ready;

void oc_serial_init(void)
{
    if (oc_serial_ready) {
        return;
    }
    serial_queue_init(&tx_qh, serial_client_cfg.tx.queue.vaddr,
                      serial_client_cfg.tx.data.size, serial_client_cfg.tx.data.vaddr);
    local_tail = tx_qh.queue->tail;
    oc_serial_ready = 1;
}

/* adapted from upstream util/putchar_serial.c (same commit), with the lazy
 * init above; identical buffering semantics (CR before LF, flush on '\n') */
void _sddf_putchar(char character)
{
    if (!oc_serial_ready) {
        oc_serial_init();
    }

    if (serial_queue_full(&tx_qh, local_tail) || serial_queue_full(&tx_qh, local_tail + 1)) {
        return;
    }

    if (character == '\n') {
        serial_enqueue_local(&tx_qh, &local_tail, '\r');
    }
    serial_enqueue_local(&tx_qh, &local_tail, character);

    /* Make changes visible to virtualiser if character is flush or if queue is now filled */
    if (serial_queue_full(&tx_qh, local_tail) || serial_queue_full(&tx_qh, local_tail + 1)
        || character == '\n') {
        serial_update_shared_tail(&tx_qh, local_tail);
        microkit_notify(OC_SERIAL_TX_CH);
    }
}

void oc_serial_puts(const char *s)
{
    while (*s) {
        _sddf_putchar(*s++);
    }
}

#ifdef oc_LOG_RELAY
/* ---- broker-child relay: oc_log lines ride the EXISTING policy-plane ring */
static mk_region *relay;
static int relay_ready;
static uint32_t relay_seq;

void oc_log_emit(const char *s)
{
    if (!relay_ready) {
        /* the ring control is zeroed BSS at this point: initialising the
         * up-ring here (in the sole producer) makes the first lines safe
         * even when this PD boots BEFORE the broker (vault 160 > broker
         * 150); the broker therefore no longer initialises the up side. */
        relay = mk_region_of(oc_reg_broker);
        oc_ring_init(&relay->up);
        relay_ready = 1;
    }
    uint32_t len = 0;
    while (s[len] && len < OC_MAX_PAYLOAD - 1) {
        len++;
    }
    len++;                                  /* ship the NUL: the broker's
                                             * oc_log_emit(pay) prints to the
                                             * terminator, and pay is a shared
                                             * static that would otherwise leak
                                             * the previous pop's bytes */
    oc_msg_hdr h = oc_msg_new(OC_LOG_SRC_PD, OC_PD_POLICY, OC_OP_LOG, relay_seq++, len);
    if (!oc_ring_push(&relay->up, &h, s)) {
        return;             /* ring full: drop the line, never block */
    }
    microkit_notify(MK_CH_BROKER);
}

#else /* top-level PD: emit straight through the serial client */

void oc_log_emit(const char *s)
{
    oc_serial_puts(s);
}

#endif /* oc_LOG_RELAY */

#else /* infrastructure PD (uart_driver, serial_virt): kernel debug console */

#include <microkit.h>

void oc_serial_init(void) {}

void _sddf_putchar(char character)
{
    microkit_dbg_putc(character);
}

void oc_serial_puts(const char *s)
{
    microkit_dbg_puts(s);
}

void oc_log_emit(const char *s)
{
    microkit_dbg_puts(s);
}

#endif /* oc_SERIAL_CLIENT */
