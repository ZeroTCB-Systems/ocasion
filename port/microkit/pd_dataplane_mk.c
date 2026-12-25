/*
 * pd_dataplane_mk.c - Microkit port: dataplane PD.
 *
 * Same in-place Ethernet/IPv4/UDP parser as the Linux prototype (bounds
 * checked, checksum-verified). Frames arrive from netin via the broker's
 * policy gate; UDP to port 7777 is delivered to appd via the broker's gate;
 * appd's UDP_SEND is rebuilt into a REAL wire frame here (L2/L3/L4 headers
 * cached from the last delivered frame) and pushed back toward netin.
 *
 * On hardware, FRAME_IN would come from an sDDF virtio-net driver PD and
 * FRAME_OUT would be DMA'd by it (pending; see PORT_NOTES.md).
 */
#include "mk_common.h"
#include "ocasion.h"
#include "src/core/dp.h"
#include "src/core/log.h"
#include <string.h>
#include "src/core/fault.h"

uint64_t oc_reg_broker;      /* patched by the microkit tool (setvar_vaddr) */

static mk_region *reg;
static uint64_t in_frames, delivered, dropped, built;
static uint64_t ns_total;   /* non-served frames (throttled logging) */

#define SRV_PORT 7777

void init(void) {
    oc_fault_configure(NULL);
    reg = mk_region_of(oc_reg_broker);
    /* the up ring MUST be initialised before the first reply push: this PD's
     * init does not log, so the relay's lazy init (mk_serial.c) never fires
     * and slots would stay 0 - push would read "full" and spin forever
     * (PORT_NOTES §12). Idempotent: the relay re-init is a no-op at that point. */
    oc_ring_init(&reg->up);
}

void notified(microkit_channel ch) {
    (void)ch;   /* single channel: id 0 -> broker */
    static oc_msg_hdr h;
    static uint8_t pay[OC_MAX_PAYLOAD];
    uint32_t len;

    /* L2/L3/L4 context of the last delivered flow (for reply building) */
    static uint8_t flow_eth_dst[6], flow_eth_src[6];
    static uint32_t flow_ip_src, flow_ip_dst;
    static uint16_t flow_sport;
    static int have_flow;
    unsigned pushed = 0;

    while (oc_ring_pop(&reg->down, &h, pay, &len)) {
        if ((oc_op)h.op == OC_OP_SHUTDOWN) return;

        if ((oc_op)h.op == OC_OP_FRAME_IN) {
            in_frames++;
            oc_parsed p;
            if (oc_dp_parse(pay, len, &p)) {
                dropped++;
                oc_log("dp-mk", "malformed frame seq=%u len=%u dropped", h.seq, len);
                continue;
            }
            if (!p.ip_csum_ok) {
                dropped++;
                oc_log("dp-mk", "ip checksum BAD seq=%u dropped", h.seq);
                continue;
            }
            if (p.proto == 17 && p.dport == SRV_PORT) {
                memcpy(flow_eth_dst, p.eth_dst, 6);   /* us (gateway) */
                memcpy(flow_eth_src, p.eth_src, 6);   /* the sender  */
                flow_ip_src = p.ip_src;
                flow_ip_dst = p.ip_dst;
                flow_sport = p.sport;
                have_flow = 1;

                oc_msg_hdr m = oc_msg_new(OC_PD_DATAPLANE, OC_PD_APPD,
                                          OC_OP_UDP_DELIVER, h.seq, (uint32_t)p.plen);
                m.fields[0] = p.sport;
                m.fields[1] = p.dport;
                m.fields[2] = p.ip_src;
                m.fields[3] = p.ip_dst;
                while (!oc_ring_push(&reg->up, &m, p.payload)) microkit_notify(MK_CH_BROKER);
                delivered++;
                pushed++;
            } else {
                dropped++;
                ns_total++;
                /* flood-era throttle: burst traffic would spam the console;
                 * log the first two, then every 50th, with the running total */
                if (ns_total <= 2 || ns_total % 50 == 0)
                    oc_log("dp-mk", "frame seq=%u proto=%u dport=%u not served - dropped (total %u)",
                           h.seq, p.proto, p.dport, (unsigned)ns_total);
            }
            continue;
        }

        if ((oc_op)h.op == OC_OP_UDP_SEND) {
            /* rebuild a real reply frame from the cached flow context */
            if (!have_flow) { dropped++; continue; }
            static uint8_t out[1600];
            size_t n = oc_dp_build_udp(out, sizeof out,
                                       flow_eth_src,   /* reply dst = sender */
                                       flow_eth_dst,   /* reply src = us     */
                                       flow_ip_dst, flow_ip_src,
                                       SRV_PORT, flow_sport,
                                       pay, len);
            if (n == 0) { dropped++; continue; }
            oc_msg_hdr m = oc_msg_new(OC_PD_DATAPLANE, OC_PD_NETIN,
                                      OC_OP_FRAME_OUT, h.seq, (uint32_t)n);
            m.fields[0] = SRV_PORT;
            m.fields[1] = flow_sport;
            m.fields[2] = flow_ip_dst;
            m.fields[3] = flow_ip_src;
            while (!oc_ring_push(&reg->up, &m, out)) microkit_notify(MK_CH_BROKER);
            built++;
            pushed++;
            oc_log("dp-mk", "rebuilt reply frame len=%u (eth+ipv4+udp, csum fresh)", (unsigned)n);
            continue;
        }
    }

    if (pushed) microkit_notify(MK_CH_BROKER);
}
