/* pd_common.h - shared helpers for PD process loops */
#ifndef OC_PD_COMMON_H
#define OC_PD_COMMON_H

#include "ocasion.h"
#include "../core/log.h"
#include "../core/fault.h"

typedef struct {
    oc_pd_id    self;
    oc_channel *up;            /* PD -> monitor */
    oc_channel *down;          /* monitor -> PD */
    const char *run;
    const char *rules_path;
    int         mode;          /* PD-specific: netin 0=sim 1=tun */
    int         demo;
    long        bench;         /* appd: PING round-trips to measure */
    uint32_t    seq;
} oc_ctx;

/* parse --role/--run/--rules/--mode/--demo/--bench; fills self from role */
int oc_pd_parse_args(int argc, char **argv, oc_ctx *c);

/* attach this PD's up/down channels by run id; returns 0 ok */
int oc_pd_attach(oc_ctx *c);

void oc_pd_send(oc_ctx *c, uint32_t dst, uint32_t op,
                const uint32_t *f, const void *pay, uint32_t len);
void oc_pd_reply(oc_ctx *c, const oc_msg_hdr *req, uint32_t op,
                 const uint32_t *f, const void *pay, uint32_t len);
bool oc_pd_pop(oc_ctx *c, oc_msg_hdr *h, uint8_t *pay, uint32_t *len);

/* blocking wait for a reply with matching seq; 0 ok, -1 timeout (4s) */
int oc_pd_wait_reply(oc_ctx *c, uint32_t op, uint32_t seq,
                     oc_msg_hdr *h, uint8_t *pay, uint32_t *len);

/* park an unrelated message so the main loop can process it later */
void oc_pd_park(const oc_msg_hdr *h, const uint8_t *pay, uint32_t len);

const char *oc_role_name(oc_pd_id id);

#endif /* OC_PD_COMMON_H */
