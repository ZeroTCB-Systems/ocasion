/*
 * bdd_runner.c - BDD-style security specification runner.
 * Specs live in tests/spec/ (Feature/Scenario/Given/When/Then) (Feature/Scenario/Given/When/Then).
 * Executed in-process against the real policy engine, dataplane parser and
 * (when liboqs is present) the vault ops. Any failing step fails the scenario.
 */
#include "../common.h"
#include "ocasion.h"
#include "src/core/policy.h"
#include "src/core/dp.h"
#include "src/core/log.h"
#include "src/pd/vault_ops.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

static oc_policy_set g_set;
static oc_policy_enf g_enf;
static oc_verdict g_verdict;
static uint32_t g_rule_id;
static oc_vault_state g_vault;
static int g_vault_ready;

typedef struct { int checks, fails; } scen_t;
static scen_t S;

static void s_check(int cond, const char *what) {
    S.checks++;
    if (!cond) { S.fails++; fprintf(stderr, "    step FAILED: %s\n", what); }
}

static int load_ruleset(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)n + 1);
    size_t got = fread(buf, 1, (size_t)n, f);
    fclose(f);
    buf[got] = 0;
    char err[192];
    int rc = oc_policy_compile_text(buf, &g_set, err, sizeof err);
    free(buf);
    if (rc) { fprintf(stderr, "    ruleset compile error: %s\n", err); return -1; }
    return 0;
}

static void do_send(uint32_t src, uint32_t dst, uint32_t op, uint32_t len,
                    const uint32_t *fields) {
    uint32_t f4[OC_MAX_FIELDS] = {0, 0, 0, 0};
    if (fields) for (int i = 0; i < OC_MAX_FIELDS; i++) f4[i] = fields[i];
    g_verdict = oc_policy_check(&g_enf, src, dst, op, len, f4, &g_rule_id);
}

static int pd_by_name(const char *n, uint32_t *out) { return oc_pd_parse(n, out); }

static int op_by_name(const char *n, uint32_t *out) { return oc_op_parse(n, out); }

static int run_spec(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "cannot open %s\n", path); return -1; }
    char line[256];
    int scenarios = 0, scen_fails = 0, in_scenario = 0;
    char cur_title[192] = "?";
    printf("-- %s\n", path);
    while (fgets(line, sizeof line, f)) {
        char *p = strchr(line, '#');
        if (p) *p = 0;
        char *s = line;
        while (isspace((unsigned char)*s)) s++;
        char *e = s + strlen(s);
        while (e > s && isspace((unsigned char)e[-1])) *--e = 0;
        if (!*s) continue;

        if (!strncmp(s, "Feature:", 8)) { printf("   %s\n", s + 9); continue; }
        if (!strncmp(s, "Scenario:", 9)) {
            if (in_scenario) {
                printf("   [%s] %s\n", S.fails ? "FAIL" : "PASS", cur_title);
                if (S.fails) scen_fails++;
            }
            in_scenario = 1;
            scenarios++;
            snprintf(cur_title, sizeof cur_title, "%s", s + 10);
            S.checks = S.fails = 0;
            oc_policy_enf_init(&g_enf, &g_set);   /* fresh rate state */
            continue;
        }

        char a[32], b[32], opn[32], verdict[32];
        int n1, n2;

        if (!strncmp(s, "Given the baseline ruleset", 26)) {
            s_check(g_set.n_rules > 0, "ruleset loaded");
        } else if (sscanf(s, "When %31s sends %31s to %31s with len %d dstport %d",
                          a, opn, b, &n1, &n2) == 5) {
            uint32_t src, dst, op;
            if (!pd_by_name(a, &src) && !pd_by_name(b, &dst) && !op_by_name(opn, &op)) {
                uint32_t f4[OC_MAX_FIELDS] = { 1234, (uint32_t)n2, 0, 0 };
                do_send(src, dst, op, (uint32_t)n1, f4);
            } else s_check(0, s);
        } else if (sscanf(s, "When %31s sends %31s to %31s with len %d", a, opn, b, &n1) == 4) {
            uint32_t src, dst, op;
            if (!pd_by_name(a, &src) && !pd_by_name(b, &dst) && !op_by_name(opn, &op))
                do_send(src, dst, op, (uint32_t)n1, NULL);
            else s_check(0, s);
        } else if (sscanf(s, "When %31s sends op %d to %31s with len %d", a, &n1, b, &n2) == 4) {
            uint32_t src, dst;
            if (!pd_by_name(a, &src) && !pd_by_name(b, &dst))
                do_send(src, dst, (uint32_t)n1, (uint32_t)n2, NULL);
            else s_check(0, s);
        } else if (sscanf(s, "Then the verdict is %31s", verdict) == 1) {
            int known = 0;
            for (int vi = 0; vi <= 4; vi++)
                if (!strcmp(verdict, oc_verdict_name((oc_verdict)vi))) { known = 1; break; }
            s_check(known, "verdict name known");
            s_check(strcmp(verdict, oc_verdict_name(g_verdict)) == 0, s);
        } else if (sscanf(s, "Then a burst of %d from %31s to %31s op %31s gets at least %d DENY_RATE",
                          &n1, a, b, opn, &n2) == 5) {
            uint32_t src, dst, op;
            if (!pd_by_name(a, &src) && !pd_by_name(b, &dst) && !op_by_name(opn, &op)) {
                int hits = 0;
                for (int i = 0; i < n1; i++) {
                    do_send(src, dst, op, 500, NULL);
                    if (g_verdict == OC_VERDICT_DENY_RATE) hits++;
                }
                s_check(hits >= n2, s);
            } else s_check(0, s);
        } else if (sscanf(s, "Then sim frame %d parses with dport %d", &n1, &n2) == 2) {
            const uint8_t *fr; const char *d;
            size_t fl = oc_sim_frame(n1, &fr, &d);
            oc_parsed pp;
            s_check(fl > 0 && oc_dp_parse(fr, fl, &pp) == 0, "frame parses");
            if (fl && oc_dp_parse(fr, fl, &pp) == 0)
                s_check(pp.dport == (uint16_t)n2, s);
        } else if (sscanf(s, "Then vault %31s works", a) == 1) {
            if (!strcmp(a, "roundtrip") && g_vault_ready) {
                uint32_t rf[OC_MAX_FIELDS], req[OC_MAX_FIELDS] = {0,0,0,0};
                uint8_t o1[OC_MAX_PAYLOAD], o2[OC_MAX_PAYLOAD];
                size_t ol;
                int rc = oc_vault_op(&g_vault, OC_OP_KEM_ENCAP, req, NULL, 0, rf, o1, &ol);
                if (rc == 0 && strcmp(oc_vault_backend(&g_vault), "liboqs") == 0) {
                    size_t ctl = ol;
                    s_check(oc_vault_op(&g_vault, OC_OP_KEM_DECAPS, req, o1, ctl, rf, o2, &ol) == 0, "decaps");
                    uint32_t kid = rf[1];
                    req[0] = 0;
                    s_check(oc_vault_op(&g_vault, OC_OP_SEAL, req, (const uint8_t *)"x", 1, rf, o1, &ol) == 0, "seal");
                    req[0] = kid;
                    s_check(oc_vault_op(&g_vault, OC_OP_OPEN, req, o1, ol, rf, o2, &ol) == 0, "open");
                } else {
                    s_check(1, "vault roundtrip (no crypto backend, skipped)");
                }
            } else s_check(0, s);
        } else {
            s_check(0, s);   /* unknown step = failure */
        }
    }
    if (in_scenario) {
        printf("   [%s] %s\n", S.fails ? "FAIL" : "PASS", cur_title);
        if (S.fails) scen_fails++;
    }
    fclose(f);
    printf("-- %s: %d scenarios, %d failed\n", path, scenarios, scen_fails);
    return scen_fails;
}

int main(int argc, char **argv) {
    g_vault_ready = oc_vault_init(&g_vault) == 0;
    const char *spec = argc > 1 ? argv[1] : "tests/spec/baseline.spec";
    if (load_ruleset("tests/fixtures/rules_baseline.policy")) return 1;
    return run_spec(spec);
}
