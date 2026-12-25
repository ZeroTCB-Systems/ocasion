/* test_policy.c - rule compiler v2: richer rules, verdicts, rate limits,
 * fail-closed behavior on broken rulesets */
#include "common.h"
#include "ocasion.h"
#include "src/core/policy.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static oc_policy_set base;

static int load_baseline(void) {
    FILE *f = fopen("tests/fixtures/rules_baseline.policy", "rb");
    if (!f) return -1;
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)n + 1);
    size_t got = fread(buf, 1, (size_t)n, f);
    fclose(f);
    buf[got] = 0;
    char err[192];
    int rc = oc_policy_compile_text(buf, &base, err, sizeof err);
    if (rc) fprintf(stderr, "baseline compile error: %s\n", err);
    free(buf);
    return rc;
}

int main(void) {
    oc_policy_enf e;
    uint32_t rid = 0;
    uint32_t f4[OC_MAX_FIELDS] = {0, 0, 0, 0};

    CHECK(load_baseline() == 0);
    CHECK(base.n_rules >= 10);
    oc_policy_enf_init(&e, &base);

    /* verdict table */
    CHECK(oc_policy_check(&e, OC_PD_APPD, OC_PD_MONITOR, OC_OP_PING, 0, f4, &rid) == OC_VERDICT_ALLOW);
    CHECK(rid == 1);
    CHECK(oc_policy_check(&e, OC_PD_APPD, OC_PD_NETIN, OC_OP_FRAME_IN, 100, f4, &rid) == OC_VERDICT_DENY);
    CHECK(rid != 0);   /* explicit deny rule */
    CHECK(oc_policy_check(&e, OC_PD_VAULT, OC_PD_APPD, 99, 10, f4, &rid) == OC_VERDICT_NO_POLICY);
    CHECK(oc_policy_check(&e, OC_PD_NETIN, OC_PD_DATAPLANE, OC_OP_FRAME_IN, 1000, f4, &rid) == OC_VERDICT_ALLOW);
    CHECK(oc_policy_check(&e, OC_PD_NETIN, OC_PD_DATAPLANE, OC_OP_FRAME_IN, 2000, f4, &rid) == OC_VERDICT_NO_POLICY);
    CHECK(oc_policy_check(&e, OC_PD_APPD, OC_PD_VAULT, OC_OP_KEM_ENCAP, 0, f4, &rid) == OC_VERDICT_ALLOW);

    /* audit rule: PING from vault -> monitor matches audit-only rule (allow+audit) */
    CHECK(oc_policy_check(&e, OC_PD_VAULT, OC_PD_MONITOR, OC_OP_PING, 0, f4, &rid) == OC_VERDICT_ALLOW);
    CHECK(rid == 2);
    CHECK(e.set.rules[1].audit == 1);

    /* dstport filter: UDP_DELIVER dataplane->appd only on 7777 */
    uint32_t port_ok[OC_MAX_FIELDS]  = { 5000, 7777, 0, 0 };
    uint32_t port_bad[OC_MAX_FIELDS] = { 5000, 80, 0, 0 };
    CHECK(oc_policy_check(&e, OC_PD_DATAPLANE, OC_PD_APPD, OC_OP_UDP_DELIVER, 100, port_ok, &rid) == OC_VERDICT_ALLOW);
    CHECK(oc_policy_check(&e, OC_PD_DATAPLANE, OC_PD_APPD, OC_OP_UDP_DELIVER, 100, port_bad, &rid) == OC_VERDICT_NO_POLICY);

    /* rate limiting: netin->dataplane FRAME_IN at 200/s */
    int rate_hits = 0;
    for (int i = 0; i < 240; i++) {
        oc_verdict v = oc_policy_check(&e, OC_PD_NETIN, OC_PD_DATAPLANE, OC_OP_FRAME_IN, 500, f4, &rid);
        if (v == OC_VERDICT_DENY_RATE) rate_hits++;
    }
    CHECK(rate_hits >= 39 && rate_hits <= 41);   /* 240 - 200 window +/jitter */

    /* fail-closed on missing/broken engine */
    oc_policy_enf bad;
    memset(&bad, 0, sizeof bad);
    rid = 123;
    CHECK(oc_policy_check(&bad, OC_PD_APPD, OC_PD_MONITOR, OC_OP_PING, 0, f4, &rid) == OC_VERDICT_NO_ENGINE);
    CHECK(rid == 0);

    /* compiler rejects bad rulesets (fail-closed at boot) */
    oc_policy_set set2;
    char err[192];
    CHECK(oc_policy_compile_text("foo src appd dst monitor op PING", &set2, err, sizeof err) == -1);
    CHECK(strstr(err, "bad verdict") != NULL);
    CHECK(oc_policy_compile_text("allow src nosuchpd dst monitor op PING", &set2, err, sizeof err) == -1);
    CHECK(oc_policy_compile_text("allow src appd dst monitor op NOSUCH", &set2, err, sizeof err) == -1);
    CHECK(oc_policy_compile_text("allow src appd dst monitor op PING len 5..2", &set2, err, sizeof err) == -1);
    CHECK(oc_policy_compile_text("", &set2, err, sizeof err) == -1);
    CHECK(oc_policy_compile_text("allow src appd dst monitor op PING unknownclause 1", &set2, err, sizeof err) == -1);
    CHECK(err[0] != 0);

    /* notes are preserved */
    const oc_rule *deny_rule = NULL;
    for (unsigned i = 0; i < base.n_rules; i++)
        if (strstr(base.rules[i].note, "keys never exported")) deny_rule = &base.rules[i];
    CHECK(deny_rule != NULL && deny_rule->verdict == OC_VERDICT_DENY);

    /* compiled programs all validate (loop-free, bounded) */
    for (unsigned i = 0; i < base.n_rules; i++)
        CHECK(oc_ovm_validate(base.rules[i].prog, base.rules[i].prog_len) == 0);

    return TEST_RESULT("test_policy");
}
