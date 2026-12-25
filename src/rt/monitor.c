/*
 * monitor.c - the trusted computing base: spawns PDs, owns all channels,
 * enforces policy on every cross-PD message, produces audit records.
 *
 * Trust model: monitor is the TCB (same as Microkit's monitor PD).
 * PDs cannot spoof src (checked against the ingress ring identity),
 * cannot reach each other directly (no rings between PDs), and see
 * every verdict enforced deny-by-default.
 */
#include "ocasion.h"
#include "core/policy.h"
#include "core/log.h"
#include "core/fault.h"
#include "pd/pd_common.h"
#include "transport.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <sys/wait.h>

static volatile sig_atomic_t g_shutdown = 0;
static void on_sig(int s) { (void)s; g_shutdown = 1; }

typedef struct {
    pid_t       pid;
    oc_pd_id    id;
    const char *name;
    oc_channel *up, *down;
} pdproc;

static pdproc g_pd[OC_PD_APPD + 1];   /* indices 1..5 (0 = monitor) */
static int    g_npd;

static oc_policy_enf g_enf;
static uint64_t fwd, dropped, spoofed, audit_sent;

static pdproc *pd_by_id(uint32_t id) {
    for (int i = 0; i < g_npd; i++)
        if (g_pd[i].id == (oc_pd_id)id) return &g_pd[i];
    return NULL;
}

static void send_audit(const oc_msg_hdr *h, oc_verdict v, uint32_t rule_id) {
    pdproc *p = pd_by_id(OC_PD_POLICY);
    if (!p) return;
    oc_audit_rec r = { h->src, h->dst, h->op, h->len, (uint32_t)v,
                       rule_id, h->seq, oc_now_ms() };
    oc_msg_hdr a = oc_msg_new(OC_PD_MONITOR, OC_PD_POLICY, OC_OP_AUDIT, 0, sizeof r);
    if (!oc_ring_push(p->down, &a, &r)) { /* audit ring full: counted by ring */ }
    audit_sent++;
}

static void shutdown_all(void) {
    for (int i = 0; i < g_npd; i++) {
        oc_msg_hdr s = oc_msg_new(OC_PD_MONITOR, (uint32_t)g_pd[i].id,
                                  OC_OP_SHUTDOWN, 0, 0);
        oc_ring_push(g_pd[i].down, &s, NULL);
    }
}

static void handle_msg(pdproc *p, oc_msg_hdr *h, const uint8_t *pay, uint32_t len) {
    if (h->magic != OC_MSG_MAGIC) { spoofed++; return; }
    if (h->src != (uint32_t)p->id) {
        spoofed++;
        oc_log("monitor", "SPOOF attempt: ring %s claims src=%s -> DROPPED",
               p->name, oc_pd_name(h->src));
        return;
    }

    if ((oc_op)h->op == OC_OP_SHUTDOWN) { g_shutdown = 1; return; }
    if ((oc_op)h->op == OC_OP_DONE) {
        oc_log("monitor", "appd reports demo complete; initiating shutdown");
        g_shutdown = 1;
        return;
    }

    /* policy gate: every cross-PD message */
    uint32_t rule_id = 0;
    oc_verdict v = oc_policy_check(&g_enf, h->src, h->dst, h->op, h->len,
                                   h->fields, &rule_id);
    if (v != OC_VERDICT_ALLOW) {
        dropped++;
        static uint32_t last_vlog_ms;
        static uint64_t vlog_hidden;
        vlog_hidden++;
        if (oc_now_ms() - last_vlog_ms > 100 || v != OC_VERDICT_DENY_RATE) {
            const oc_rule *r = rule_id ? &g_enf.set.rules[rule_id - 1] : NULL;
            oc_log("monitor", "%s %s->%s %s len=%u (%s %u)%s",
                   oc_verdict_name(v), oc_pd_name(h->src), oc_pd_name(h->dst),
                   oc_op_name(h->op), h->len,
                   r ? "rule" : "no rule", rule_id,
                   v == OC_VERDICT_DENY_RATE ? " [throttled]" : "");
            if (r && r->note[0]) oc_log("monitor", "  rule %u note: \"%s\"", rule_id, r->note);
            last_vlog_ms = oc_now_ms();
        }
        send_audit(h, v, rule_id);
        return;
    }
    if (rule_id && g_enf.set.rules[rule_id - 1].audit) send_audit(h, v, rule_id);

    /* route */
    if (h->dst == OC_PD_MONITOR) {
        if ((oc_op)h->op == OC_OP_PING) {
            oc_msg_hdr rep = *h;
            rep.src = OC_PD_MONITOR;
            rep.seq = h->seq;          /* same seq: request/reply correlate */
            oc_ring_push(p->down, &rep, NULL);
            fwd++;
            return;
        }
        dropped++;
        return;
    }
    pdproc *d = pd_by_id(h->dst);
    if (!d) { dropped++; return; }
    if (!oc_ring_push(d->down, h, pay)) {
        dropped++;
        static uint32_t last_log_ms;
        static uint64_t since_last;
        since_last++;
        if (oc_now_ms() - last_log_ms > 200) {
            oc_log("monitor", "down ring of %s full: %llu msgs dropped (bounded, throttled log)",
                   d->name, (unsigned long long)since_last);
            last_log_ms = oc_now_ms();
        }
        return;
    }
    fwd++;
}

int main(int argc, char **argv) {
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    oc_fault_configure(NULL);

    const char *run = "demo", *rules = NULL, *pd_dir = ".";
    int netin_mode = 0, appd_demo = 0;
    long bench = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--run") && i + 1 < argc)         run = argv[++i];
        else if (!strcmp(argv[i], "--rules") && i + 1 < argc)  rules = argv[++i];
        else if (!strcmp(argv[i], "--pd-dir") && i + 1 < argc) pd_dir = argv[++i];
        else if (!strcmp(argv[i], "--netin-mode") && i + 1 < argc) netin_mode = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--demo"))                   appd_demo = 1;
        else if (!strcmp(argv[i], "--bench") && i + 1 < argc)  bench = atol(argv[++i]);
        else if (!strcmp(argv[i], "-h")) {
            printf("usage: oc-monitor --run <id> --rules <file> --pd-dir <dir> "
                   "[--netin-mode 0|1] [--demo] [--bench N]\n");
            return 0;
        }
    }
    if (!rules) { fprintf(stderr, "oc-monitor: --rules required\n"); return 2; }

    /* load policy: fail-closed at boot */
    FILE *f = fopen(rules, "rb");
    if (!f) { fprintf(stderr, "oc-monitor: cannot open %s\n", rules); return 2; }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    if (n < 0 || n > (1 << 20)) { fprintf(stderr, "rules size bad\n"); return 2; }
    char *text = malloc((size_t)n + 1);
    size_t got = fread(text, 1, (size_t)n, f);
    fclose(f);
    text[got] = 0;

    oc_policy_set set;
    char err[192];
    if (oc_policy_compile_text(text, &set, err, sizeof err)) {
        fprintf(stderr, "oc-monitor: policy compile FAILED: %s\nrefusing to start\n", err);
        free(text);
        return 2;
    }
    free(text);
    oc_policy_enf_init(&g_enf, &set);
    oc_log("monitor", "policy loaded: %u rules (deny-by-default)", set.n_rules);

    /* channels */
    static const struct { oc_pd_id id; const char *name; } pds[] = {
        {OC_PD_POLICY, "policy"}, {OC_PD_VAULT, "vault"},
        {OC_PD_NETIN, "netin"}, {OC_PD_DATAPLANE, "dataplane"}, {OC_PD_APPD, "appd"},
    };
    for (unsigned i = 0; i < sizeof pds / sizeof pds[0]; i++) {
        char nm[64];
        pdproc *p = &g_pd[g_npd++];
        p->id = pds[i].id;
        p->name = pds[i].name;
        snprintf(nm, sizeof nm, "up_%s", p->name);
        int rc = oc_shm_create(run, nm, &p->up);
        if (rc) { fprintf(stderr, "shm create %s: %s\n", nm, strerror(-rc)); return 2; }
        snprintf(nm, sizeof nm, "down_%s", p->name);
        rc = oc_shm_create(run, nm, &p->down);
        if (rc) { fprintf(stderr, "shm create %s: %s\n", nm, strerror(-rc)); return 2; }
    }

    /* spawn PDs */
    char pa_run[64], pa_rules[256], pa_mode[16], pa_bench[32];
    snprintf(pa_run, sizeof pa_run, "%s", run);
    snprintf(pa_rules, sizeof pa_rules, "%s", rules);
    snprintf(pa_mode, sizeof pa_mode, "%d", netin_mode);
    snprintf(pa_bench, sizeof pa_bench, "%ld", bench);
    for (int i = 0; i < g_npd; i++) {
        pdproc *p = &g_pd[i];
        char path[300];
        snprintf(path, sizeof path, "%s/oc-%s", pd_dir, p->name);
        char *argv2[12];
        int ai = 0;
        argv2[ai++] = path;
        argv2[ai++] = (char *)"--role"; argv2[ai++] = (char *)p->name;
        argv2[ai++] = (char *)"--run";  argv2[ai++] = pa_run;
        argv2[ai++] = (char *)"--rules";argv2[ai++] = pa_rules;
        if (p->id == OC_PD_NETIN) {
            argv2[ai++] = (char *)"--mode"; argv2[ai++] = pa_mode;
        }
        if (p->id == OC_PD_APPD && appd_demo) {
            argv2[ai++] = (char *)"--demo";
            argv2[ai++] = (char *)"--bench"; argv2[ai++] = pa_bench;
        }
        argv2[ai] = NULL;
        pid_t pid = fork();
        if (pid < 0) { perror("fork"); return 2; }
        if (pid == 0) {
            execv(path, argv2);
            fprintf(stderr, "exec %s failed: %s\n", path, strerror(errno));
            _exit(127);
        }
        p->pid = pid;
        oc_log("monitor", "spawned %s (pid %d)", p->name, (int)pid);
    }

    /* main mediation loop */
    oc_msg_hdr h;
    uint8_t pay[OC_MAX_PAYLOAD];
    uint32_t len;
    while (!g_shutdown) {
        int activity = 0;
        for (int i = 0; i < g_npd; i++) {
            while (oc_ring_pop(g_pd[i].up, &h, pay, &len)) {
                activity = 1;
                handle_msg(&g_pd[i], &h, pay, len);
            }
        }
        /* reap dead children */
        for (int i = 0; i < g_npd; i++) {
            if (g_pd[i].pid > 0) {
                int st;
                pid_t r = waitpid(g_pd[i].pid, &st, WNOHANG);
                if (r == g_pd[i].pid) g_pd[i].pid = -1;   /* exited */
                else if (r < 0) g_pd[i].pid = -1;
            }
        }
        if (!activity) usleep(60);
    }
    shutdown_all();

    /* wait for PDs (max 2s) */
    for (int t = 0; t < 200; t++) {
        int alive = 0;
        for (int i = 0; i < g_npd; i++)
            if (g_pd[i].pid > 0) { alive++; waitpid(g_pd[i].pid, NULL, WNOHANG); }
        if (!alive) break;
        usleep(10000);
    }
    for (int i = 0; i < g_npd; i++)
        if (g_pd[i].pid > 0) { kill(g_pd[i].pid, SIGKILL); waitpid(g_pd[i].pid, NULL, 0); }

    oc_log("monitor", "==== stats ====");
    oc_log("monitor", "policy: allow=%llu deny=%llu rate=%llu nopolicy=%llu",
           (unsigned long long)g_enf.stat_allow, (unsigned long long)g_enf.stat_deny,
           (unsigned long long)g_enf.stat_rate, (unsigned long long)g_enf.stat_nopolicy);
    oc_log("monitor", "ipc: forwarded=%llu dropped=%llu spoofed=%llu audit_records=%llu",
           (unsigned long long)fwd, (unsigned long long)dropped,
           (unsigned long long)spoofed, (unsigned long long)audit_sent);
    for (int i = 0; i < g_npd; i++) {
        oc_log("monitor", "ring %s: up dropped=%llu down dropped=%llu",
               g_pd[i].name,
               (unsigned long long)atomic_load(&g_pd[i].up->ring.dropped),
               (unsigned long long)atomic_load(&g_pd[i].down->ring.dropped));
        char nm[64];
        snprintf(nm, sizeof nm, "up_%s", g_pd[i].name);
        oc_shm_close(run, nm, 1);
        snprintf(nm, sizeof nm, "down_%s", g_pd[i].name);
        oc_shm_close(run, nm, 1);
    }
    oc_log("monitor", "shutdown complete");
    return 0;
}
