/*
 * pd_nettap_mk.c - Microkit port: passive MIRROR client of the netcopy PD
 * (the sDDF rx copy component). Proof that the net plane is multi-client.
 *
 * What it is: an sDDF net CLIENT like netin (same queue ABI, own private
 * rx buffers), but rx-only - it has no tx queues and no policy-plane
 * channel at all. It receives a copy of every ingress frame netcopy fans
 * out, counts it, logs it and returns the buffer. It cannot ACT on what it
 * sees: no egress path exists (nothing to notify toward the wire) and no
 * policy ring exists (nothing to push frames into). Observation only - the
 * policy gate still sees every frame through netin, exactly as before.
 *
 * Contract (netcopy is the producer, sddf_qemu_aarch64_plat.h):
 *   netcopy fills our rx active queue -> notifies us (ch0) -> we drain,
 *   log, return buffers to our rx free queue -> notify netcopy (ch0) so a
 *   stalled policy path (netin backpressure) can retry.
 * If our free queue is empty, netcopy DROPS the mirror copy and counts it -
 * best effort by design: the mirror can never throttle the policy path.
 */
#include "mk_common.h"
#include "sddf_qemu_aarch64_plat.h"
#include "src/core/log.h"
#include "src/core/fault.h"
#include <sddf/network/constants.h>
#include <sddf/network/queue.h>
#include <string.h>

static net_queue_handle_t rxq;
static unsigned mirror_count, mirror_bytes;

void init(void) {
    oc_fault_configure(NULL);

    net_queue_init(&rxq, (net_queue_t *)(uintptr_t)OC_TAP_RXQ_FREE,
                   (net_queue_t *)(uintptr_t)OC_TAP_RXQ_ACTIVE, OC_TAP_NUM_BUFFERS);
    net_buffers_init(&rxq, (uintptr_t)OC_TAP_RXDATA_VADDR);
    /* we are the consumer of our own active queue (producer = netcopy) */
    net_request_signal_active(&rxq);

    oc_log("nettap", "mirror client armed: %u x %uB private buffers, rx-only "
           "(no tx queues, no policy channels - cannot act on frames)",
           OC_TAP_NUM_BUFFERS, NET_BUFFER_SIZE);
}

static void tap_drain(void)
{
    net_buff_desc_t b;
    unsigned n = 0;
    int freed = 0;

    while (net_dequeue_active(&rxq, &b) == 0) {
        const uint8_t *frame = (const uint8_t *)(uintptr_t)b.io_or_offset;
        unsigned len = b.len;
        unsigned et = len >= 14 ? (((unsigned)frame[12] << 8) | frame[13]) : 0;

        mirror_count++;
        mirror_bytes += len;
        n++;

        oc_log("nettap", "mirror #%u len=%u eth=%x (fan-out copy from netcopy)",
               mirror_count, len, et);

        b.len = 0;
        if (net_enqueue_free(&rxq, b) != 0) break;
        freed = 1;
    }

    /* re-arm + lost-wakeup recheck: netcopy cancels consumer_signalled
     * before notifying, so after every batch we must request again */
    net_request_signal_active(&rxq);

    if (freed) microkit_notify(OC_TAP_CH_COPY);
    if (!net_queue_empty_active(&rxq)) tap_drain();

    if (n > 0)
        oc_log("nettap", "drained %u mirrored frames (total %u frames, %u bytes)",
               n, mirror_count, mirror_bytes);
}

void notified(microkit_channel ch)
{
    if (ch == OC_TAP_CH_COPY) { tap_drain(); return; }
    if (ch == OC_TAP_CH_SERIAL) {
        /* serial virtualiser's consumer-signal back-notify (this PD is also
         * an sDDF serial client): swallow SILENTLY - logging it would
         * recurse (log -> serial flush -> back-notify -> log ...) */
        return;
    }
    oc_log("nettap", "notification on unexpected channel %u - ignored", (unsigned)ch);
}
