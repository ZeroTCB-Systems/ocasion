/*
 * pd_netcopy_mk.c - Microkit port: the sDDF rx COPY COMPONENT (upstream
 * shape, post-0.4.0). Pure software PD: no device, no IRQ, notify-driven.
 *
 * Upstream sDDF inserts exactly this kind of PD between a NIC driver and its
 * virtual clients so that (a) clients never share DMA memory with the
 * driver and (b) more than one client can exist at all. The driver keeps
 * ONE client - this PD - on the physical side; every ingress frame is
 * memcpy'd into per-client PRIVATE buffers; client egress is memcpy'd into
 * driver DMA buffers (tx fan-in). Hand-filled configs come from
 * sddf_qemu_aarch64_plat.h (no sdfgen in this build, PORT_NOTES.md).
 *
 * Clients (SDF order, sddf_qemu_aarch64_plat.h):
 *   client 0 = netin  (policy path, tx + rx): every frame MUST reach it -
 *             if its rx free queue is empty the drain STOPS with the frame
 *             still in the driver rx active queue (backpressure toward the
 *             device), never a dropped policy frame.
 *   client 1 = nettap (rx-only mirror): best effort - if its free queue is
 *             empty the mirror copy is dropped and counted; the mirror can
 *             never throttle the policy path.
 *
 * Physical side (driver): netcopy owns the driver DMA buffers, fills the
 * driver rx free queue at init (the job netin's init used to do) and the
 * driver's boot rx_provide() drains it - no boot notification needed, same
 * bootstrap the netin->driver pair used before.
 *
 * Notify discipline (both proven shapes in this tree, see pd_netin_mk.c and
 * the vendored driver sddf/drivers/network/virtio/common/ethernet.c):
 *   - copy plays the DRIVER role toward its clients: notify a client only
 *     when it transferred AND that client's consumer_signalled flag says it
 *     wants the signal (net_require_signal_* -> cancel -> notify).
 *   - copy plays the CLIENT role toward the driver: unconditional notify
 *     whenever it returned buffers (the driver re-arms and re-checks the
 *     queue itself in rx_provide/tx_provide).
 *   - every queue copy CONSUMES is re-armed (net_request_signal_*) after
 *     each drain plus a lost-wakeup recheck, exactly like netin does.
 */
#include "mk_common.h"
#include "sddf_qemu_aarch64_plat.h"
#include "src/core/log.h"
#include "src/core/fault.h"
#include <sddf/network/constants.h>
#include <sddf/network/queue.h>
#include <sddf/util/util.h>
#include <string.h>

/* ---- physical side (driver): the queues + DMA buffers netcopy owns ---- */
static net_queue_handle_t drv_rx, drv_tx;

/* ---- virtual client 0: netin (tx + rx) ---- */
static net_queue_handle_t nin_rx, nin_tx;

/* ---- virtual client 1: nettap (rx only) ---- */
static net_queue_handle_t tap_rx;

/* ---- tx fan-in bookkeeping: client buffers in flight to the driver ----
 * FIFO: the driver completes tx buffers in order, so popping one in-flight
 * client descriptor per freed DMA buffer keeps the mapping. Capacity equals
 * the client tx queue depth (OC_NET_NUM_BUFFERS). */
static net_buff_desc_t inflight[OC_NET_NUM_BUFFERS];
static uint32_t infl_head, infl_tail;   /* pop, push */

/* ---- counters (audit trail; printed per batch) ---- */
static unsigned batch_no, rx_total, mir_netin_total, mir_tap_total, tap_drops;
static unsigned tx_batch_no, tx_total, tx_done_total;

void init(void) {
    oc_fault_configure(NULL);

    /* physical side: driver queues + our DMA buffers */
    net_queue_init(&drv_rx, (net_queue_t *)(uintptr_t)OC_NET_RXQ_FREE,
                   (net_queue_t *)(uintptr_t)OC_NET_RXQ_ACTIVE, OC_NET_NUM_BUFFERS);
    net_queue_init(&drv_tx, (net_queue_t *)(uintptr_t)OC_NET_TXQ_FREE,
                   (net_queue_t *)(uintptr_t)OC_NET_TXQ_ACTIVE, OC_NET_NUM_BUFFERS);
    /* netcopy owns the driver DMA buffers: fill BOTH driver free queues with
     * the whole data regions (identity-mapped, io_or_offset = phys). The rx
     * ring feeds the device's rx path at the driver's boot rx_provide(); the
     * tx ring is what client egress is memcpy'd into - without it every tx
     * would stall on an empty driver free ring. */
    net_buffers_init(&drv_rx, (uintptr_t)OC_NET_RXDATA_VADDR);
    net_buffers_init(&drv_tx, (uintptr_t)OC_NET_TXDATA_VADDR);
    /* we CONSUME the driver rx active queue (producer = driver) and the
     * driver tx free queue (producer = driver tx_return) - arm both */
    net_request_signal_active(&drv_rx);
    net_request_signal_free(&drv_tx);

    /* virtual clients: the CLIENTS fill their own free queues in their own
     * init() (netin 145 and nettap 135 both boot before eth_driver 120, and
     * netin boots before us - we only ever drain them at runtime) */
    net_queue_init(&nin_rx, (net_queue_t *)(uintptr_t)OC_NETIN_RXQ_FREE,
                   (net_queue_t *)(uintptr_t)OC_NETIN_RXQ_ACTIVE, OC_NET_NUM_BUFFERS);
    net_queue_init(&nin_tx, (net_queue_t *)(uintptr_t)OC_NETIN_TXQ_FREE,
                   (net_queue_t *)(uintptr_t)OC_NETIN_TXQ_ACTIVE, OC_NET_NUM_BUFFERS);
    net_queue_init(&tap_rx, (net_queue_t *)(uintptr_t)OC_TAP_RXQ_FREE,
                   (net_queue_t *)(uintptr_t)OC_TAP_RXQ_ACTIVE, OC_TAP_NUM_BUFFERS);

    oc_log("netcopy", "copy component up: physical=eth_driver (%u DMA bufs x %uB), "
           "clients=2 (netin policy path tx+rx, nettap rx-only mirror %u bufs)",
           OC_NET_NUM_BUFFERS, NET_BUFFER_SIZE, OC_TAP_NUM_BUFFERS);
}

/* ---- rx: driver active -> per-client memcpy -> client active ------------ */

static void copy_rx_drain(void)
{
    net_buff_desc_t db, cb, tb;
    unsigned n_frames = 0, n_netin = 0, n_tap = 0, n_drop = 0;
    int reprocess = 1;

    while (reprocess) {
        reprocess = 0;
        while (!net_queue_empty_active(&drv_rx)) {
            /* policy path backpressure: never dequeue a frame we cannot
             * hand to netin - leave it in the driver active queue and let
             * netin's next free-return notification (ch2) retry */
            if (net_queue_empty_free(&nin_rx)) break;

            int err = net_dequeue_active(&drv_rx, &db);
            if (err) break;
            const uint8_t *frame = (const uint8_t *)(uintptr_t)db.io_or_offset;
            uint16_t len = db.len;
            n_frames++;

            /* client 0 (netin): mandatory */
            (void)net_dequeue_free(&nin_rx, &cb);
            memcpy((void *)(uintptr_t)cb.io_or_offset, frame, len);
            cb.len = len;
            if (net_enqueue_active(&nin_rx, cb) == 0) { n_netin++; mir_netin_total++; }

            /* client 1 (nettap): best-effort mirror */
            if (!net_queue_empty_free(&tap_rx)) {
                (void)net_dequeue_free(&tap_rx, &tb);
                memcpy((void *)(uintptr_t)tb.io_or_offset, frame, len);
                tb.len = len;
                if (net_enqueue_active(&tap_rx, tb) == 0) { n_tap++; mir_tap_total++; }
            } else {
                n_drop++; tap_drops++;
            }

            rx_total++;

            /* the DMA buffer is consumed: back to the driver's free queue */
            db.len = 0;
            if (net_enqueue_free(&drv_rx, db) != 0) break;
        }

        /* re-arm the driver's rx-active producer signal + lost-wakeup
         * recheck (the driver cancels before notifying, netin-style) */
        net_request_signal_active(&drv_rx);
        if (!net_queue_empty_active(&drv_rx) && !net_queue_empty_free(&nin_rx))
            reprocess = 1;
    }

    /* driver-role notify discipline toward the clients (conditional) */
    if (n_netin && net_require_signal_active(&nin_rx)) {
        net_cancel_signal_active(&nin_rx);
        microkit_notify(OC_COPY_CH_NETIN_RX);
    }
    if (n_tap && net_require_signal_active(&tap_rx)) {
        net_cancel_signal_active(&tap_rx);
        microkit_notify(OC_COPY_CH_TAP_RX);
    }
    /* client role toward the driver: unconditional when DMA buffers were
     * returned (the driver's rx_provide re-arms and re-checks by itself) */
    if (n_frames > 0)
        microkit_notify(OC_COPY_CH_DRV_RX);

    if (n_frames > 0)
        oc_log("netcopy", "rx batch #%u: %u frames, netin=%u tap=%u drops=%u (total rx=%u)",
               ++batch_no, n_frames, n_netin, n_tap, n_drop, rx_total);
}

/* ---- tx: netin active -> driver DMA -> device; completions back ---------- */

static void copy_tx_provide(void)
{
    net_buff_desc_t cb, db;
    unsigned moved = 0;
    int reprocess = 1;

    while (reprocess) {
        reprocess = 0;
        while (!net_queue_empty_active(&nin_tx)) {
            /* no free driver DMA buffer -> leave the client frame in place,
             * retry when the driver returns tx buffers (ch1) */
            if (net_queue_empty_free(&drv_tx)) break;

            (void)net_dequeue_active(&nin_tx, &cb);
            (void)net_dequeue_free(&drv_tx, &db);
            memcpy((void *)(uintptr_t)db.io_or_offset,
                   (const void *)(uintptr_t)cb.io_or_offset, cb.len);
            db.len = cb.len;
            (void)net_enqueue_active(&drv_tx, db);

            /* remember the client buffer; returned FIFO on completion */
            inflight[infl_tail % OC_NET_NUM_BUFFERS] = cb;
            infl_tail++;
            moved++; tx_total++;
        }
        /* re-arm the driver tx-free producer signal (we are its consumer)
         * so the driver's tx_return notify reaches us when it stalls */
        net_request_signal_free(&drv_tx);
        if (!net_queue_empty_free(&drv_tx) && !net_queue_empty_active(&nin_tx))
            reprocess = 1;
    }

    if (moved) {
        /* client-role unconditional notify toward the driver */
        microkit_notify(OC_COPY_CH_DRV_TX);
        oc_log("netcopy", "tx batch #%u: %u frames to driver (total tx=%u)",
               ++tx_batch_no, moved, tx_total);
    }
}

static void copy_tx_complete(void)
{
    net_buff_desc_t db;
    unsigned done = 0;

    /* one freed DMA buffer per in-flight client buffer, in FIFO order.
     * NEVER dequeue more driver buffers than in-flight entries: buffers
     * beyond that belong to the NEXT tx batch (stalled frames waiting in
     * nin_tx active) and must stay in the driver free ring for it. */
    while (infl_head < infl_tail && net_dequeue_free(&drv_tx, &db) == 0) {
        net_buff_desc_t cb = inflight[infl_head % OC_NET_NUM_BUFFERS];
        infl_head++;
        cb.len = 0;
        (void)net_enqueue_free(&nin_tx, cb);
        done++; tx_done_total++;
    }

    /* re-arm the driver tx-free producer signal + lost-wakeup recheck;
     * stalled client tx may now proceed */
    net_request_signal_free(&drv_tx);
    if (!net_queue_empty_free(&drv_tx) && !net_queue_empty_active(&nin_tx))
        copy_tx_provide();

    if (done && net_require_signal_free(&nin_tx)) {
        net_cancel_signal_free(&nin_tx);
        microkit_notify(OC_COPY_CH_NETIN_TX);
    }
}

void notified(microkit_channel ch)
{
    switch (ch) {
    case OC_COPY_CH_DRV_RX:     copy_rx_drain(); break;
    case OC_COPY_CH_DRV_TX:     copy_tx_complete(); break;
    case OC_COPY_CH_NETIN_RX:   copy_rx_drain(); break;   /* buffers returned */
    case OC_COPY_CH_NETIN_TX:   copy_tx_provide(); break; /* egress queued   */
    case OC_COPY_CH_TAP_RX:     copy_rx_drain(); break;   /* mirror buffers returned */
    case OC_COPY_CH_SERIAL:
        /* the serial virtualiser's consumer-signal back-notify lands here
         * (this PD is also an sDDF serial CLIENT): swallow SILENTLY -
         * logging it would recurse (log -> serial flush -> back-notify ->
         * log ...), the same recursion the eth_driver avoids (VENDOR.md
         * patch 4). */
        break;
    default:
        oc_log("netcopy", "notification on unexpected channel %u - ignored", (unsigned)ch);
        break;
    }
}
