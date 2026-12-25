/*
 * pd_netin_mk.c - Microkit port: frame source/sink PD, now with a REAL NIC
 * backend through a vendored upstream sDDF virtio-net driver PD.
 *
 * Two backends, same wire-format frames:
 *   sim (canned): the 4 synthetic Ethernet/IPv4/UDP frames from the Linux
 *                 prototype, pushed through the policy gate as before.
 *   net (sDDF):   real frames to/from QEMU's virtio-net-device via the
 *                 sDDF network queue ABI (free/active + NET_BUFFER_SIZE
 *                 buffers). Since the copy component (post-0.4.0) netin is
 *                 a CLIENT of the netcopy PD, not of the driver: the driver
 *                 talks only to netcopy, which memcpy's every ingress frame
 *                 into netin's PRIVATE client buffers and forwards netin's
 *                 egress toward the driver. Per-client private memory is
 *                 the whole point: clients never share DMA with the driver.
 *
 * sDDF client contract (include/sddf/network/queue.h), netcopy as the peer:
 *   rx: netcopy fills our rx active queue -> notifies us (ch1) -> we
 *       process, return buffers to our rx free queue -> notify netcopy
 *       (ch1) -> it re-uses them for the next copied batch.
 *   tx: we take buffers from OUR tx free queue, fill, enqueue to tx active,
 *       notify netcopy (ch2) -> it memcpy's into driver DMA buffers and the
 *       device sends; netcopy returns our buffers to our tx free queue and
 *       notifies us (ch2).
 * Client data regions are plain cached RAM (no DMA here): netcopy writes
 * them on the same core, so cached mappings are coherent (same argument as
 * the policy rings). Buffer descriptors' io_or_offset are the client-region
 * vaddrs both PDs agree on (sddf_qemu_aarch64_plat.h).
 *
 * Demo (QEMU slirp user networking):
 *   1. ARP request  "who has 10.0.2.2"  -> slirp replies -> REAL rx frame.
 *   2. UDP 10.0.2.15:7777 -> 10.0.2.2:7777 -> slirp forwards to host
 *      127.0.0.1:7777 where host_udp_listen.py captures it -> REAL tx frame.
 *   Both frames ALSO enter the broker policy pipeline as FRAME_IN, so the
 *   gate sees real NIC traffic, not only canned frames. The nettap mirror
 *   PD receives its own copy of every frame from netcopy (fan-out proof).
 */
#include "mk_common.h"
#include "ocasion.h"
#include "src/core/dp.h"
#include "src/core/log.h"
#include "src/core/fault.h"
#include "sddf_qemu_aarch64_plat.h"
#include <sddf/network/constants.h>
#include <sddf/network/queue.h>
#include <string.h>

uint64_t oc_reg_broker;      /* patched by the microkit tool (setvar_vaddr) */

static mk_region *reg;
static unsigned injected, egress, egress_bytes;
static unsigned sim_sent;
static int burst_injected;

/* ---- sDDF client state ---- */
static net_queue_handle_t rxq, txq;
static unsigned real_rx_count, real_tx_count, real_rx_bytes, real_tx_bytes, tx_drops;
static int arp_sent, udp_sent, gw_mac_known;
static uint8_t gw_mac[6];

/* demo addresses (slirp): 10.0.2.15 = guest, 10.0.2.2 = gateway */
static const uint8_t ip_self[4]  = { 10, 0, 2, 15 };
static const uint8_t ip_gw[4]    = { 10, 0, 2, 2 };
static const uint8_t eth_bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
static const uint8_t eth_self[6] = { OC_NET_MAC0, OC_NET_MAC1, OC_NET_MAC2,
                                     OC_NET_MAC3, OC_NET_MAC4, OC_NET_MAC5 };

/* ---- small frame builders ------------------------------------------- */

static uint16_t ip_csum(const uint8_t *h, unsigned hdr_len)
{
    uint32_t sum = 0;
    for (unsigned i = 0; i < hdr_len; i += 2)
        sum += ((uint32_t)h[i] << 8) | h[i + 1];
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)(~sum & 0xffff);
}

/* enqueue a built frame to netcopy (client tx free -> active -> notify ch2);
 * netcopy memcpy's it into a driver DMA buffer and the device sends it */
static void real_tx(const uint8_t *frame, unsigned len)
{
    net_buff_desc_t b;
    if (net_dequeue_free(&txq, &b) != 0) {
        tx_drops++;
        oc_log("netin-mk", "tx drop (no free sDDF buffer) total=%u", tx_drops);
        return;
    }
    uint8_t *buf = (uint8_t *)(uintptr_t)b.io_or_offset;  /* client region vaddr */
    if (len > NET_BUFFER_SIZE) len = NET_BUFFER_SIZE;
    memcpy(buf, frame, len);
    b.len = (uint16_t)len;
    if (net_enqueue_active(&txq, b) != 0) { tx_drops++; return; }
    real_tx_count++;
    real_tx_bytes += len;
    microkit_notify(OC_NET_CH_TX);
}

static void send_arp_request(void)
{
    static uint8_t f[42];
    memcpy(f, eth_bcast, 6);
    memcpy(f + 6, eth_self, 6);
    f[12] = 0x08; f[13] = 0x06;                 /* ethertype ARP */
    f[14] = 0x00; f[15] = 0x01;                 /* htype ethernet */
    f[16] = 0x08; f[17] = 0x00;                 /* ptype ipv4 */
    f[18] = 6; f[19] = 4;                       /* hlen, plen */
    f[20] = 0x00; f[21] = 0x01;                 /* oper = request */
    memcpy(f + 22, eth_self, 6);                /* sha */
    memcpy(f + 28, ip_self, 4);                 /* spa */
    memset(f + 32, 0, 6);                       /* tha (unknown) */
    memcpy(f + 38, ip_gw, 4);                   /* tpa = gateway */
    arp_sent = 1;
    oc_log("netin-mk", "sddf tx ARP request: who has 10.0.2.2? tell 10.0.2.15 (real NIC frame)");
    real_tx(f, sizeof(f));
}

static void send_udp_demo(void)
{
    static uint8_t f[14 + 20 + 8 + 48];
    const char *msg = "ocasion virtio-net: real frame via sDDF driver PD";
    unsigned plen = 0;
    while (msg[plen]) plen++;
    unsigned udp_len = 8 + plen, ip_len = 20 + udp_len;

    memcpy(f, gw_mac, 6);                       /* dst = gateway MAC (ARP reply) */
    memcpy(f + 6, eth_self, 6);
    f[12] = 0x08; f[13] = 0x00;                 /* ethertype ipv4 */
    uint8_t *ip = f + 14;
    ip[0] = 0x45; ip[1] = 0; ip[2] = (uint8_t)(ip_len >> 8); ip[3] = (uint8_t)ip_len;
    ip[4] = 0; ip[5] = 1; ip[6] = 0; ip[7] = 0; /* id, no flags */
    ip[8] = 64; ip[9] = 17;                     /* ttl, proto udp */
    ip[10] = ip[11] = 0;                        /* csum placeholder */
    memcpy(ip + 12, ip_self, 4);
    memcpy(ip + 16, ip_gw, 4);
    uint16_t c = ip_csum(ip, 20);
    ip[10] = (uint8_t)(c >> 8); ip[11] = (uint8_t)c;
    uint8_t *udp = ip + 20;
    udp[0] = 0x1e; udp[1] = 0x61;               /* sport 7777 */
    udp[2] = 0x1e; udp[3] = 0x61;               /* dport 7777 */
    udp[4] = (uint8_t)(udp_len >> 8); udp[5] = (uint8_t)udp_len;
    udp[6] = udp[7] = 0;                        /* csum 0 (legal for ipv4) */
    memcpy(udp + 8, msg, plen);
    udp_sent = 1;
    oc_log("netin-mk", "sddf tx UDP %s:%u -> %s:%u len=%u (on the wire; see README pcap notes)",
           OC_DEMO_IP, OC_DEMO_UDP_PORT, OC_DEMO_GW, OC_DEMO_UDP_PORT, (unsigned)sizeof(f));
    real_tx(f, (unsigned)sizeof(f));
}

/* ---- rx: sDDF active queue -> log + broker policy pipeline ---- */

static void real_rx_process(void)
{
    static oc_msg_hdr h;
    net_buff_desc_t b;
    int pushed = 0, freed = 0;

    while (net_dequeue_active(&rxq, &b) == 0) {
        uint8_t *frame = (uint8_t *)(uintptr_t)b.io_or_offset;  /* client region vaddr */
        unsigned len = b.len;
        real_rx_count++;
        real_rx_bytes += len;

        unsigned et = ((unsigned)frame[12] << 8) | frame[13];
        if (et == 0x0806 && len >= 42 && ((frame[20] << 8) | frame[21]) == 2) {
            /* ARP reply: remember the gateway MAC for UDP tx */
            memcpy(gw_mac, frame + 22, 6);
            gw_mac_known = 1;
            oc_log("netin-mk",
                   "sddf rx ARP REPLY: 10.0.2.2 is at %x:%x:%x:%x:%x:%x (real NIC frame #%u len=%u)",
                   gw_mac[0], gw_mac[1], gw_mac[2], gw_mac[3], gw_mac[4], gw_mac[5],
                   real_rx_count, len);
        } else if (et == 0x0800 && len >= 34) {
            unsigned proto = frame[23] & 0xff;
            unsigned src = ((unsigned)frame[26] << 24) | ((unsigned)frame[27] << 16)
                         | ((unsigned)frame[28] << 8) | frame[29];
            if (proto == 17 && len >= 42) {
                /* UDP: log ports + bounded payload (ingress demo from host) */
                unsigned sp = ((unsigned)frame[34] << 8) | frame[35];
                unsigned dp = ((unsigned)frame[36] << 8) | frame[37];
                unsigned ulen = (((unsigned)frame[38] << 8) | frame[39]) & 0xffff;
                unsigned plen = ulen > 8 ? ulen - 8 : 0;
                if (plen > 48) plen = 48;
                static char pbuf[49];
                for (unsigned i = 0; i < plen; i++) {
                    char c = (char)frame[42 + i];
                    pbuf[i] = (c >= 0x20 && c < 0x7f) ? c : '.';
                }
                pbuf[plen] = 0;
                oc_log("netin-mk", "sddf rx UDP %u.%u.%u.%u:%u -> %u (payload %uB): \"%s\" (#%u)",
                       (src >> 24) & 0xff, (src >> 16) & 0xff, (src >> 8) & 0xff, src & 0xff,
                       sp, dp, (unsigned)(ulen > 8 ? ulen - 8 : 0), pbuf, real_rx_count);
            } else {
                oc_log("netin-mk", "sddf rx IPv4 proto=%u src=%u.%u.%u.%u len=%u (#%u)",
                       proto, (src >> 24) & 0xff, (src >> 16) & 0xff, (src >> 8) & 0xff,
                       src & 0xff, len, real_rx_count);
            }
        } else {
            oc_log("netin-mk", "sddf rx frame ethertype=0x%04x len=%u (#%u)", et, len, real_rx_count);
        }

        /* every real frame also goes through the broker policy gate */
        h = oc_msg_new(OC_PD_NETIN, OC_PD_DATAPLANE, OC_OP_FRAME_IN,
                       1000u + real_rx_count, (uint32_t)len);
        /* ring full -> wake the broker and retry: it is higher-priority, so
         * the notify preempts us and it drains before we spin again (a bare
         * spin would deadlock - the broker is blocked on this channel) */
        while (!oc_ring_push(&reg->up, &h, frame)) microkit_notify(MK_CH_BROKER);
        pushed = 1;

        b.len = 0;
        if (net_enqueue_free(&rxq, b) != 0) break;
        freed = 1;
    }

    /* re-arm the signal request: netcopy cancels consumer_signalled before
     * notifying, so after every batch we must request again or the next
     * batch never wakes us */
    net_request_signal_active(&rxq);

    if (pushed) microkit_notify(MK_CH_BROKER);
    if (freed)  microkit_notify(OC_NET_CH_RX);   /* netcopy re-uses the buffers */
    if (gw_mac_known && !udp_sent) send_udp_demo();

    /* timer-era proof, fired ONLY after the NIC demo completed (ARP reply
     * learned, UDP tx on the wire): a 230-frame burst against rule 8 (rate
     * 200/s in a 1-second window). The window advances on timer-server
     * ticks, not on direct CNTPCT reads - the broker closes the window with
     * ~200 allowed and ~30 DENY_RATE verdicts. Running the burst before the
     * NIC demo would rate-deny the real ARP reply (it shares the window). */
    if (udp_sent && !burst_injected) {
        burst_injected = 1;
        const uint8_t *f;
        const char *d;
        size_t n = oc_sim_frame(3, &f, &d);   /* frame #4: udp dport 9999 */
        oc_log("netin-mk", "rate burst: 230 frames vs rule 8 rate 200/s (1s window, tick-driven)");
        for (unsigned i = 0; i < 230; i++) {
            oc_msg_hdr m = oc_msg_new(OC_PD_NETIN, OC_PD_DATAPLANE, OC_OP_FRAME_IN,
                                      2000u + i, (uint32_t)n);
            /* ring full -> wake the broker (higher priority) and retry */
            while (!oc_ring_push(&reg->up, &m, f)) microkit_notify(MK_CH_BROKER);
        }
        injected += 230;
        microkit_notify(MK_CH_BROKER);   /* announce the final ring batch */
        oc_log("netin-mk", "burst injected: 230 frames into the policy pipeline");
    }

    /* close the lost-wakeup window: frames delivered while consumer_signalled
     * was 1 (driver cancelled before notifying) are still in the queue */
    if (!net_queue_empty_active(&rxq)) real_rx_process();
}

/* ---- Microkit PD entry points ---------------------------------------- */

void init(void) {
    oc_fault_configure(NULL);
    reg = mk_region_of(oc_reg_broker);
    oc_ring_init(&reg->up);   /* up ring before first use (see pd_dataplane_mk.c) */
    sim_sent = 0;
    burst_injected = 0;

    /* sDDF client queues live in OUR private client regions (netcopy memcpy's
     * frames into them; no DMA here). The flag arming inverts vs the old
     * driver-client shape: we are the CONSUMER of our own rx active queue
     * (producer = netcopy notifies us conditionally) and of our own tx free
     * queue (producer = netcopy notifies us when it returns completed tx
     * buffers). */
    net_queue_init(&rxq, (net_queue_t *)(uintptr_t)OC_NETIN_RXQ_FREE,
                   (net_queue_t *)(uintptr_t)OC_NETIN_RXQ_ACTIVE, OC_NET_NUM_BUFFERS);
    net_queue_init(&txq, (net_queue_t *)(uintptr_t)OC_NETIN_TXQ_FREE,
                   (net_queue_t *)(uintptr_t)OC_NETIN_TXQ_ACTIVE, OC_NET_NUM_BUFFERS);
    net_buffers_init(&rxq, (uintptr_t)OC_NETIN_RXDATA_VADDR);
    net_buffers_init(&txq, (uintptr_t)OC_NETIN_TXDATA_VADDR);
    net_request_signal_active(&rxq);
    net_request_signal_free(&txq);

    oc_log("netin-mk", "booted: %u canned frames queued + sddf virtio-net backend (%u bufs x %uB, mac %x:%x:%x:%x:%x:%x)",
           oc_sim_frame_count(), OC_NET_NUM_BUFFERS, NET_BUFFER_SIZE,
           eth_self[0], eth_self[1], eth_self[2], eth_self[3], eth_self[4], eth_self[5]);
}

void notified(microkit_channel ch) {
    static oc_msg_hdr h;
    static uint8_t pay[OC_MAX_PAYLOAD];
    uint32_t len;

    if (ch == OC_NET_CH_RX) { real_rx_process(); return; }
    if (ch == OC_NET_CH_TX) return;   /* netcopy returned our tx buffers */

    /* ch == MK_CH_BROKER: kick */

    /* egress: FRAME_OUT rebuilt by dataplane -> real NIC via sDDF tx */
    while (oc_ring_pop(&reg->down, &h, pay, &len)) {
        if ((oc_op)h.op == OC_OP_SHUTDOWN) return;
        if ((oc_op)h.op == OC_OP_FRAME_OUT) {
            egress++;
            egress_bytes += len;
            oc_log("netin-mk", "egress FRAME_OUT #%u len=%u (sddf tx -> NIC)",
                   egress, len);
            real_tx(pay, len);
        }
    }

    /* inject any not-yet-sent canned frames (real wire-format frames) */
    unsigned pushed = 0;
    while ((int)sim_sent < (int)oc_sim_frame_count()) {
        const uint8_t *f;
        const char *d;
        size_t n = oc_sim_frame(sim_sent, &f, &d);
        oc_msg_hdr m = oc_msg_new(OC_PD_NETIN, OC_PD_DATAPLANE, OC_OP_FRAME_IN,
                                  (uint32_t)(sim_sent + 1), (uint32_t)n);
        while (!oc_ring_push(&reg->up, &m, f)) microkit_notify(MK_CH_BROKER);
        oc_log("netin-mk", "inject #%u len=%u: %s", sim_sent + 1, (unsigned)n, d);
        injected++;
        sim_sent++;
        pushed++;
    }

    /* (the timer-era rate-burst proof runs from the rx path once the NIC
     * demo completes - see real_rx_process) */

    /* real-NIC demo: ARP discovery first; UDP follows on the ARP reply. */
    int first_arp = !arp_sent;
    if (first_arp) send_arp_request();

    if (pushed || first_arp) microkit_notify(MK_CH_BROKER);
}
