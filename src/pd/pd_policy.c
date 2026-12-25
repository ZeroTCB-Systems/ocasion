/* pd_policy.c - audit + query PD: loads rules, logs every verdict,
 * answers POLICY_QUERY. Enforcement copy runs in the monitor TCB. */
#include "pd_common.h"
#include "../core/policy.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char *read_rules(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0 || n > 1 << 20) { fclose(f); return NULL; }
    char *buf = malloc((size_t)n + 1);
    size_t got = fread(buf, 1, (size_t)n, f);
    fclose(f);
    buf[got] = 0;
    return buf;
}

typedef struct { oc_ctx *c; oc_policy_enf enfl; FILE *audit; uint64_t audited, queried; } pstate;

static void audit_one(pstate *s, const oc_msg_hdr *h, const uint8_t *pay, uint32_t len) {
    (void)h;
    const oc_audit_rec *r = (const oc_audit_rec *)pay;
    if (len < sizeof(oc_audit_rec)) return;
    s->audited++;
    if (s->audit)
        fprintf(s->audit, "%u\t%s -> %s %s len=%u verdict=%s rule=%u seq=%u\n",
                r->ts_ms, oc_pd_name(r->src), oc_pd_name(r->dst), oc_op_name(r->op),
                r->len, oc_verdict_name((oc_verdict)r->verdict), r->rule_id, r->seq);
}

static void handle_query(pstate *s, const oc_msg_hdr *h, const uint8_t *pay, uint32_t len) {
    /* payload: src,dst,op,len,f0..f3 (8 u32) */
    uint32_t q[8] = {0,0,0,0,0,0,0,0};
    if (len != sizeof q) return;
    memcpy(q, pay, sizeof q);
    s->queried++;
    uint32_t rule_id = 0;
    oc_verdict v = oc_policy_check(&s->enfl, q[0], q[1], q[2], q[3], &q[4], &rule_id);
    uint32_t verdict = (uint32_t)v;
    oc_pd_reply(s->c, h, OC_OP_POLICY_QUERY, &verdict, NULL, 0);
}

int oc_pd_run(oc_ctx *c) {
    char *text = read_rules(c->rules_path);
    if (!text) { oc_log("policy", "cannot read rules '%s'", c->rules_path); return 2; }
    oc_policy_set set;
    char err[192];
    if (oc_policy_compile_text(text, &set, err, sizeof err)) {
        oc_log("policy", "rules compile FAILED: %s (fail-closed)", err);
        free(text);
        return 2;
    }
    free(text);

    pstate s; s.c = c;
    oc_policy_enf_init(&s.enfl, &set);
    char path[160];
    snprintf(path, sizeof path, "audit-%s.log", c->run);
    s.audit = fopen(path, "a");
    s.audited = s.queried = 0;

    oc_log("policy", "rules loaded (%u rules); audit file %s", set.n_rules, path);

    oc_msg_hdr h;
    uint8_t pay[OC_MAX_PAYLOAD];
    uint32_t len;
    for (;;) {
        while (oc_pd_pop(c, &h, pay, &len)) {
            if ((oc_op)h.op == OC_OP_AUDIT) { audit_one(&s, &h, pay, len); continue; }
            if ((oc_op)h.op == OC_OP_POLICY_QUERY) { handle_query(&s, &h, pay, len); continue; }
            if ((oc_op)h.op == OC_OP_SHUTDOWN) goto done;
        }
        usleep(200);
    }
done:
    if (s.audit) fclose(s.audit);
    oc_log("policy", "exit: audited=%llu queries=%llu",
           (unsigned long long)s.audited, (unsigned long long)s.queried);
    return 0;
}
