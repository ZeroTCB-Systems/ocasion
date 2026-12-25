/* pd_dataplane.c - packet path PD: parse, filter, forward (zero-copy parse) */
#include "pd_common.h"
#include "../core/dp.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static uint64_t in_frames, delivered, egress, dropped;

/* cached L2 addresses from the most recent inbound frame (demo: one client) */
static uint8_t last_eth_src[6], last_eth_dst[6];
static int have_l2;

#define SRV_PORT 7777
#define SRV_IP   ((10u << 24) | 1u)

int oc_pd_run(oc_ctx *c) {
    oc_log("dataplane", "serving UDP dport %u (zero-copy in-place parse)", SRV_PORT);

    oc_msg_hdr h;
    uint8_t pay[OC_MAX_PAYLOAD];
    uint32_t len;
    for (;;) {
        while (oc_pd_pop(c, &h, pay, &len)) {
            if ((oc_op)h.op == OC_OP_SHUTDOWN) goto done;

            if ((oc_op)h.op == OC_OP_FRAME_IN) {
                in_frames++;
                oc_parsed p;
                if (oc_dp_parse(pay, len, &p)) { dropped++; continue; }
                memcpy(last_eth_src, p.eth_src, 6);
                memcpy(last_eth_dst, p.eth_dst, 6);
                have_l2 = 1;
                if (p.proto == 17 && p.dport == SRV_PORT) {
                    uint32_t f4[OC_MAX_FIELDS] =
                        { p.sport, p.dport, p.ip_src, p.ip_dst };
                    oc_pd_send(c, OC_PD_APPD, OC_OP_UDP_DELIVER, f4,
                               p.payload, (uint32_t)p.plen);
                    delivered++;
                } else {
                    dropped++;
                    oc_log("dataplane", "drop frame: proto=%u dport=%u (not served)",
                           p.proto, p.dport);
                }
                continue;
            }

            if ((oc_op)h.op == OC_OP_UDP_SEND) {
                /* appd reply: f0=sport f1=dport f2=ip_src f3=ip_dst */
                if (!have_l2 || len == 0) { dropped++; continue; }
                uint8_t out[OC_MAX_MSG_LEN];
                size_t n = oc_dp_build_udp(out, sizeof out,
                                           last_eth_src, last_eth_dst,
                                           h.fields[2], h.fields[3],
                                           (uint16_t)h.fields[0], (uint16_t)h.fields[1],
                                           pay, len);
                if (!n) { dropped++; continue; }
                uint32_t f4[OC_MAX_FIELDS] = {0, 0, 0, 0};
                oc_pd_send(c, OC_PD_NETIN, OC_OP_FRAME_OUT, f4, out, (uint32_t)n);
                egress++;
                continue;
            }
        }
        usleep(150);
    }
done:
    oc_log("dataplane", "exit: in=%llu delivered=%llu egress=%llu dropped=%llu",
           (unsigned long long)in_frames, (unsigned long long)delivered,
           (unsigned long long)egress, (unsigned long long)dropped);
    return 0;
}
