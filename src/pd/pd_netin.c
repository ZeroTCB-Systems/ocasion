/* pd_netin.c - frame source/sink PD: TUN (real frames, needs root) or sim */
#include "pd_common.h"
#include "../net/tun.h"
#include "../core/dp.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/select.h>

static uint64_t injected, egress;

static void inject_frame(oc_ctx *c, const uint8_t *f, size_t n) {
    uint32_t f4[OC_MAX_FIELDS] = {0, 0, 0, 0};
    oc_pd_send(c, OC_PD_DATAPLANE, OC_OP_FRAME_IN, f4, f, (uint32_t)n);
    injected++;
}

int oc_pd_run(oc_ctx *c) {
    int tunfd = -1;
    if (c->mode == 1) {
        tunfd = oc_tun_open("ocasion0");
        if (tunfd < 0) {
            oc_log("netin", "TUN open failed (%s); falling back to sim. "
                   "Run as root and create 'ocasion0' for real frames.",
                   strerror(-tunfd));
            c->mode = 0;
        } else {
            oc_log("netin", "TUN 'ocasion0' open: real frames active");
        }
    }
    if (c->mode == 0) oc_log("netin", "sim mode: injecting canned frames");

    oc_msg_hdr h;
    uint8_t pay[OC_MAX_PAYLOAD];
    uint32_t len;
    int sim_sent = 0, burst = 0;
    unsigned nf = oc_sim_frame_count();
    uint32_t last_inject = oc_now_ms();

    for (;;) {
        /* 1) TUN readable? -> FRAME_IN */
        if (tunfd >= 0) {
            fd_set rd;
            struct timeval tv = {0, 0};
            FD_ZERO(&rd);
            FD_SET(tunfd, &rd);
            if (select(tunfd + 1, &rd, NULL, NULL, &tv) > 0) {
                uint8_t fr[OC_MAX_MSG_LEN];
                int n = oc_tun_read(tunfd, fr, sizeof fr);
                if (n > 0 && n <= (int)OC_MAX_MSG_LEN) {
                    uint32_t f4[OC_MAX_FIELDS] = {0, 0, 0, 0};
                    oc_pd_send(c, OC_PD_DATAPLANE, OC_OP_FRAME_IN, f4, fr, (uint32_t)n);
                    injected++;
                }
            }
        }

        /* 2) sim schedule: 4 demo frames, then a 230-frame rate-limit burst */
        if (c->mode == 0) {
            uint32_t now = oc_now_ms();
            if (sim_sent < (int)nf && now - last_inject > 30) {
                const uint8_t *f; const char *d;
                size_t n = oc_sim_frame(sim_sent, &f, &d);
                oc_log("netin", "inject[%d]: %s", sim_sent, d);
                inject_frame(c, f, n);
                sim_sent++;
                last_inject = now;
            } else if (sim_sent >= (int)nf && burst == 0 && now - last_inject > 60) {
                oc_log("netin", "rate burst: 230 frames vs rule rate 200/s");
                for (int i = 0; i < 230; i++)
                    { const uint8_t *f; const char *d;
                      size_t n = oc_sim_frame(0, &f, &d); inject_frame(c, f, n); (void)d; }
                burst = 1;
                last_inject = now;
            }
        }

        /* 3) egress: FRAME_OUT from dataplane */
        while (oc_pd_pop(c, &h, pay, &len)) {
            if ((oc_op)h.op == OC_OP_FRAME_OUT) {
                egress++;
                oc_parsed p;
                char dport_info[48] = "";
                if (oc_dp_parse(pay, len, &p) == 0 && p.proto == 17)
                    snprintf(dport_info, sizeof dport_info, " udp dport=%u", p.dport);
                if (tunfd >= 0) oc_tun_write(tunfd, pay, len);
                else oc_log("netin", "sim-sink: frame out %u bytes%s", len, dport_info);
                continue;
            }
            if ((oc_op)h.op == OC_OP_SHUTDOWN) goto done;
        }
        usleep(300);
    }
done:
    oc_log("netin", "exit: injected=%llu egress=%llu",
           (unsigned long long)injected, (unsigned long long)egress);
    if (tunfd >= 0) close(tunfd);
    return 0;
}
