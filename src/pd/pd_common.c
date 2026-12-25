/* pd_common.c - argument parsing, channel attach, send/reply helpers */

#include "pd_common.h"
#include "../rt/transport.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sched.h>
#include <errno.h>

const char *oc_role_name(oc_pd_id id) {
    switch (id) {
    case OC_PD_POLICY:    return "policy";
    case OC_PD_VAULT:     return "vault";
    case OC_PD_NETIN:     return "netin";
    case OC_PD_DATAPLANE: return "dataplane";
    case OC_PD_APPD:      return "appd";
    default:              return "?";
    }
}

int oc_pd_parse_args(int argc, char **argv, oc_ctx *c) {
    memset(c, 0, sizeof(*c));
    c->self = OC_PD_UNKNOWN;
    const char *role = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--role") && i + 1 < argc)        role = argv[++i];
        else if (!strcmp(argv[i], "--run") && i + 1 < argc)    c->run = argv[++i];
        else if (!strcmp(argv[i], "--rules") && i + 1 < argc)  c->rules_path = argv[++i];
        else if (!strcmp(argv[i], "--mode") && i + 1 < argc)   c->mode = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--demo"))                   c->demo = 1;
        else if (!strcmp(argv[i], "--bench") && i + 1 < argc)  c->bench = atol(argv[++i]);
        else if (!strcmp(argv[i], "-h")) {
            fprintf(stderr, "usage: %s --role <pd> --run <id> --rules <file> [--mode 0|1] [--demo] [--bench N]\n", argv[0]);
            return 1;
        }
    }
    if (!role || !c->run) { fprintf(stderr, "pd: --role and --run required\n"); return -1; }
    struct { const char *n; oc_pd_id id; } tab[] = {
        {"policy", OC_PD_POLICY}, {"vault", OC_PD_VAULT},
        {"netin", OC_PD_NETIN}, {"dataplane", OC_PD_DATAPLANE}, {"appd", OC_PD_APPD},
    };
    for (unsigned i = 0; i < sizeof tab / sizeof tab[0]; i++)
        if (!strcmp(role, tab[i].n)) { c->self = tab[i].id; break; }
    if (c->self == OC_PD_UNKNOWN) { fprintf(stderr, "pd: bad role '%s'\n", role); return -1; }
    return 0;
}

int oc_pd_attach(oc_ctx *c) {
    char nm[64];
    snprintf(nm, sizeof nm, "up_%s", oc_role_name(c->self));
    int rc = oc_shm_attach(c->run, nm, &c->up);
    if (rc) { fprintf(stderr, "pd %s: attach %s failed: %s\n", oc_role_name(c->self), nm, strerror(-rc)); return rc; }
    snprintf(nm, sizeof nm, "down_%s", oc_role_name(c->self));
    rc = oc_shm_attach(c->run, nm, &c->down);
    if (rc) { fprintf(stderr, "pd %s: attach %s failed: %s\n", oc_role_name(c->self), nm, strerror(-rc)); return rc; }
    return 0;
}

void oc_pd_send(oc_ctx *c, uint32_t dst, uint32_t op,
                const uint32_t *f, const void *pay, uint32_t len) {
    oc_msg_hdr h = oc_msg_new((uint32_t)c->self, dst, op, ++c->seq, len);
    if (f) for (int i = 0; i < OC_MAX_FIELDS; i++) h.fields[i] = f[i];
    while (!oc_ring_push(c->up, &h, pay)) usleep(200);  /* bounded backpressure */
}

void oc_pd_reply(oc_ctx *c, const oc_msg_hdr *req, uint32_t op,
                 const uint32_t *f, const void *pay, uint32_t len) {
    oc_msg_hdr h = oc_msg_new((uint32_t)c->self, req->src, op, req->seq, len);
    if (f) for (int i = 0; i < OC_MAX_FIELDS; i++) h.fields[i] = f[i];
    while (!oc_ring_push(c->up, &h, pay)) usleep(200);
}

/* pending-message queue: wait_reply() parks unrelated messages here so the
 * main loop can still process them (bounded, static, no malloc). */
#define OC_PEND_MAX 64
static oc_msg_hdr pend_h[OC_PEND_MAX];
static uint8_t pend_pay[OC_PEND_MAX][OC_MAX_PAYLOAD];
static uint32_t pend_len[OC_PEND_MAX];
static unsigned pend_head, pend_tail;

bool oc_pd_pop(oc_ctx *c, oc_msg_hdr *h, uint8_t *pay, uint32_t *len) {
    if (pend_head != pend_tail) {
        unsigned i = pend_head & (OC_PEND_MAX - 1);
        *h = pend_h[i];
        memcpy(pay, pend_pay[i], pend_len[i]);
        *len = pend_len[i];
        pend_head++;
        return true;
    }
    return oc_ring_pop(c->down, h, pay, len);
}

void oc_pd_park(const oc_msg_hdr *h, const uint8_t *pay, uint32_t len) {
    if (pend_tail - pend_head >= OC_PEND_MAX) return;   /* bounded, drop */
    unsigned i = pend_tail & (OC_PEND_MAX - 1);
    pend_h[i] = *h;
    memcpy(pend_pay[i], pay, len);
    pend_len[i] = len;
    pend_tail++;
}

int oc_pd_wait_reply(oc_ctx *c, uint32_t op, uint32_t seq,
                     oc_msg_hdr *h, uint8_t *pay, uint32_t *len) {
    uint32_t deadline = oc_now_ms() + 4000;
    unsigned spins = 0;
    for (;;) {
        while (oc_ring_pop(c->down, h, pay, len)) {
            if (h->seq == seq && h->op == op) return 0;
            oc_pd_park(h, pay, *len);
        }
        if (oc_now_ms() > deadline) return -1;
        /* busy-spin briefly, then relax (keeps bench round-trips fast) */
        if (++spins < 64) sched_yield();
        else usleep(60);
    }
}
