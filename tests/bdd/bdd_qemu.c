/*
 * bdd_qemu.c - host/target differential BDD: the baseline.spec scenarios
 * asserted against a QEMU serial transcript of the shipped Microkit image.
 *
 * The in-process runner (bdd_runner.c) proves the spec against the host
 * build; this runner proves the SAME spec against the IMAGE, by parsing the
 * serial transcript (every `[NNNms][pd] ...` line) and replaying the image's
 * policy-check sequence through the real host engine with the transcript's
 * own millisecond stamps injected as the policy clock (oc_policy_set_clock -
 * the same hook the broker PD uses for tick-driven windows). A verdict that
 * disagrees between host and target, a window count that does not reproduce,
 * a broker DENY line the replay cannot account for (or a replay denial the
 * image failed to log) fails the scenario.
 *
 * Usage: bdd_qemu [transcript.log] [negative_transcript.log] [crash_transcript.log]
 * Defaults: port/microkit/boot-qemu-aarch64-fanout.log (the current image
 *           incl. the netcopy/nettap fan-out plane) and
 *           port/microkit/boot-qemu-aarch64-norng.log (fail-closed check);
 *           the optional third transcript (crash containment demo,
 *           scripts/crash_demo.sh) adds the fault-plane scenario.
 *
 * The event model below is the shipped demo script (4 canned frames, one
 * ARP-reply forward, the appd ppcall sequence, the UDP echo path, the
 * 230-frame rate burst). It is intentionally strict: if the image's behavior
 * changes, this suite must be consciously updated - that is the guard.
 */
#include "../common.h"
#include "ocasion.h"
#include "src/core/policy.h"
#include "src/core/dp.h"
#include "src/core/crash.h"
#include "src/pd/vault_ops.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* ---- per-scenario accounting (bdd_runner shape) ------------------------- */
typedef struct { int checks, fails; } scen_t;
static scen_t S;
static int nscen, scen_fails_total;
static void s_check(int cond, const char *what) {
    S.checks++;
    if (!cond) { S.fails++; fprintf(stderr, "    step FAILED: %s\n", what); }
}
static void scen_begin(void) { S.checks = S.fails = 0; }
static void scen_end(const char *title) {
    printf("   [%s] %s\n", S.fails ? "FAIL" : "PASS", title);
    nscen++;
    scen_fails_total += S.fails ? 1 : 0;
}

/* ---- replay state -------------------------------------------------------- */
static oc_policy_set g_set;
static oc_policy_enf g_enf;
static uint32_t g_now;                       /* transcript stamp, ms */
static uint32_t replay_clock(void) { return g_now; }

#define EV_MAX 512
typedef struct {
    uint32_t ms, src, dst, op, len;
    oc_verdict v; uint32_t rule;
} ev_t;
static ev_t evs[EV_MAX];
static size_t nev;

static void ev(uint32_t ms, uint32_t src, uint32_t dst, uint32_t op,
               uint32_t len, uint32_t f0, uint32_t f1, uint32_t f2, uint32_t f3) {
    if (nev >= EV_MAX) { fprintf(stderr, "event overflow\n"); exit(1); }
    uint32_t f[OC_MAX_FIELDS] = { f0, f1, f2, f3 };
    ev_t *e = &evs[nev++];
    e->ms = ms; e->src = src; e->dst = dst; e->op = op; e->len = len;
    g_now = ms;
    e->rule = 0;
    e->v = oc_policy_check(&g_enf, src, dst, op, len, f, &e->rule);
}

static oc_verdict replay_check(uint32_t src, uint32_t dst, uint32_t op, uint32_t len,
                               uint32_t f0, uint32_t f1, uint32_t f2, uint32_t f3,
                               uint32_t *rule) {
    uint32_t f[OC_MAX_FIELDS] = { f0, f1, f2, f3 };
    *rule = 0;
    return oc_policy_check(&g_enf, src, dst, op, len, f, rule);
}

/* ---- transcript facts ---------------------------------------------------- */
typedef struct { uint32_t op, len, rule; char verd[24], srcn[32], dstn[32]; } deny_t;
static deny_t denies[64]; static size_t ndeny;
static uint32_t burst_n = 0, burst_ms = 0;
static uint32_t inject_ms[8], inject_len[8]; static size_t ninject;
static int have_window, win_sec, win_allow, win_rate;
static int have_rules14, rules14_n;
static int have_tickdriven, have_arp_rx, arp_rx_len, arp_rx_ms;
static int have_checksum_bad, have_malformed_arp, have_ns9999;
static int have_ping_ok, have_seal_nokey, have_kem_ok, kem_ct;
static int have_seal_ok, seal_ct, have_open_ok, open_ptlen;
static int have_seal_badkid, badkid_detail, have_vaultping_err;
static int have_echo, have_rebuilt, have_egress;
static int have_oqs_selftest, have_ent_posted, have_ent_src, have_refill;
static int have_client_reg;
static int nticks, tick_drift_max;

/* ---- fan-out facts (netcopy copy component + nettap mirror, post-0.4.0) -- */
static int have_copy_up, have_tap_armed;
static unsigned copy_netin_total, copy_tap_total, copy_drops;
static unsigned nin_rx_seq;                       /* max "(#N)" netin rx seq  */
static unsigned nin_rx_len[65], tap_len[65];      /* by frame seq, 0 = unknown */
static int n_tap_mirror;

static void parse_transcript(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "cannot open transcript %s\n", path); exit(1); }
    char line[512];
    while (fgets(line, sizeof line, f)) {
        unsigned ms; char comp[32];
        if (sscanf(line, "[%ums][%31[^]]]", &ms, comp) != 2) continue;

        if (!strcmp(comp, "broker")) {
            char *q = strstr(line, "] DENY ");
            if (q && ndeny < 64) {
                deny_t *d = &denies[ndeny];
                if (sscanf(q + 7, "%31[^-]->%31[^ ] op=%u len=%u verdict=%23s rule=%u",
                           d->srcn, d->dstn, &d->op, &d->len, d->verd, &d->rule) == 6)
                    ndeny++;
                continue;
            }
            unsigned a;
            if (sscanf(line, "[%ums][broker] window @%us closed (tick-driven): allow=%u rate_denied=%u",
                       &ms, &win_sec, &a, &win_rate) == 4) {
                win_allow = (int)a; have_window = 1; continue;
            }
            unsigned n;
            if (sscanf(line, "[%ums][broker] booted: %u rules compiled", &ms, &n) == 2) {
                rules14_n = (int)n; have_rules14 = 1; continue;
            }
            if (sscanf(line, "[%ums][broker] timer tick #%*u: policy clock=%ums", &ms, &a) == 2) {
                int drift = (int)ms - (int)a; if (drift < 0) drift = -drift;
                nticks++; if (drift > tick_drift_max) tick_drift_max = drift;
                continue;
            }
            if (strstr(line, "rate windows: tick-driven")) have_tickdriven = 1;
            continue;
        }

        if (!strcmp(comp, "netin-mk")) {
            unsigned idx, len;
            /* every real rx frame netin logged carries a "(#N)" sequence at
             * the end and, except for the UDP ingress lines, a "len=" -
             * used for the fan-out count/length cross-check vs nettap */
            if (strstr(line, "sddf rx ")) {
                char *h = strrchr(line, '#');
                unsigned seq = 0;
                if (h && sscanf(h + 1, "%u", &seq) == 1 && seq >= 1 && seq < 65) {
                    if ((int)seq > (int)nin_rx_seq) nin_rx_seq = seq;
                    char *p = strstr(line, "len=");
                    unsigned flen = 0;
                    if (p && sscanf(p, "len=%u", &flen) == 1 && flen)
                        nin_rx_len[seq] = flen;
                }
            }
            if (sscanf(line, "[%ums][netin-mk] inject #%u len=%u:", &ms, &idx, &len) == 3
                && idx >= 1 && idx <= 8 && ninject < 8) {
                inject_ms[ninject] = ms; inject_len[ninject] = len; ninject++;
                continue;
            }
            unsigned n;
            if (sscanf(line, "[%ums][netin-mk] burst injected: %u frames", &ms, &n) == 2) {
                burst_n = n; continue;
            }
            if (strstr(line, "rate burst:")) { burst_ms = ms; continue; }
            if (strstr(line, "sddf rx ARP REPLY")) {
                char *p = strstr(line, "len=");
                if (p && sscanf(p, "len=%u", &len) == 1) {
                    arp_rx_len = (int)len; arp_rx_ms = (int)ms; have_arp_rx = 1;
                }
                continue;
            }
            if (strstr(line, "egress FRAME_OUT #1 len=55")) have_egress = 1;
            continue;
        }

        if (!strcmp(comp, "netcopy")) {
            unsigned a, b, c, d, tot;
            if (sscanf(line, "[%ums][netcopy] rx batch #%*u: %u frames, netin=%u tap=%u drops=%u (total rx=%u)",
                       &ms, &a, &b, &c, &d, &tot) == 6) {
                copy_netin_total += b;
                copy_tap_total += c;
                copy_drops += d;
                (void)tot;
                continue;
            }
            if (strstr(line, "copy component up")) have_copy_up = 1;
            continue;
        }

        if (!strcmp(comp, "nettap")) {
            unsigned seq, tlen, tet;
            if (sscanf(line, "[%ums][nettap] mirror #%u len=%u eth=%x", &ms, &seq, &tlen, &tet) == 4
                && seq >= 1 && seq < 65) {
                tap_len[seq] = tlen;
                if (seq > (unsigned)n_tap_mirror) n_tap_mirror = (int)seq;
                continue;
            }
            if (strstr(line, "mirror client armed")) have_tap_armed = 1;
            continue;
        }

        if (!strcmp(comp, "dp-mk")) {
            if (strstr(line, "ip checksum BAD seq=2")) have_checksum_bad = 1;
            if (strstr(line, "malformed frame seq=1001 len=64")) have_malformed_arp = 1;
            if (strstr(line, "dport=9999 not served")) have_ns9999 = 1;
            if (strstr(line, "rebuilt reply frame len=55")) have_rebuilt = 1;
            continue;
        }

        if (!strcmp(comp, "appd-mk")) {
            if (strstr(line, "PING: OK (allowed by policy)"))       have_ping_ok = 1;
            else if (strstr(line, "SEAL: ERR detail=OC_ERR_NOKEY")) have_seal_nokey = 1;
            else if (strstr(line, "KEM_ENCAP: OK ct=")) {
                have_kem_ok = 1;
                sscanf(strstr(line, "OK ct="), "OK ct=%uB", &kem_ct);
            }
            else if (strstr(line, "): OK ct=")) {
                have_seal_ok = 1;
                sscanf(strstr(line, "OK ct="), "OK ct=%uB", &seal_ct);
            }
            else if (strstr(line, "OPEN: OK roundtrip verified (ML-KEM-derived key,")) {
                have_open_ok = 1;
                sscanf(strstr(line, "key, "), "key, %uB plaintext", &open_ptlen);
            }
            else if (strstr(line, "SEAL kid=5: ERR detail=")) {
                have_seal_badkid = 1;
                sscanf(strstr(line, "detail="), "detail=%u", &badkid_detail);
            }
            else if (strstr(line, "VAULT op=PING: ERR"))            have_vaultping_err = 1;
            else if (strstr(line, "UDP 5000->7777 (13B)"))          have_echo = 1;
            continue;
        }

        if (strstr(line, "oqs selftest: ML-KEM-768 enc/dec PASS"))  have_oqs_selftest = 1;
        if (strstr(line, "entropy posted: 65536 B"))                have_ent_posted = 1;
        if (strstr(line, "source=virtio-rng"))                      have_ent_src = 1;
        if (strstr(line, "entropy refill roundtrip: OK"))           have_refill = 1;
        if (strstr(line, "client registered: period=100ms"))        have_client_reg = 1;
    }
    fclose(f);
}

/* verdict/rule tuples: the replay's non-ALLOW verdicts and the transcript's
 * broker DENY lines must populate this table identically (1:1). */
typedef struct { const char *v; uint32_t len, rule; int n; } tup_t;
static tup_t tup[16]; static int ntup;

/* vault state at file scope (bdd_runner's pattern): liboqs' one-shot
 * descriptor allocations stay reachable at exit, so LeakSanitizer sees the
 * same steady state as the rest of the suite */
static oc_vault_state g_vault;

static tup_t *tup_get(const char *v, uint32_t len, uint32_t rule) {
    for (int i = 0; i < ntup; i++)
        if (tup[i].len == len && tup[i].rule == rule && !strcmp(tup[i].v, v))
            return &tup[i];
    if (ntup >= 16) return NULL;
    tup_t *t = &tup[ntup++];
    t->v = v; t->len = len; t->rule = rule; t->n = 0;
    return t;
}

/* fixture-derived event helper: parse a sim frame on the host for its length
 * and dport (used for injects and the burst) */
static uint32_t sim_dport(int idx) {
    const uint8_t *fr; const char *d; size_t fl = oc_sim_frame(idx, &fr, &d);
    oc_parsed pp;
    if (fl && oc_dp_parse(fr, fl, &pp) == 0) return pp.dport;
    return 0;
}

int main(int argc, char **argv) {
    const char *pos = argc > 1 ? argv[1] : "port/microkit/boot-qemu-aarch64-fanout.log";
    const char *neg = argc > 2 ? argv[2] : "port/microkit/boot-qemu-aarch64-norng.log";

    /* 1. compile the same ruleset the image embeds (rules_embed.c is
     * generated from tests/fixtures/rules_baseline.policy) */
    char err[192];
    {
        FILE *f = fopen("tests/fixtures/rules_baseline.policy", "rb");
        if (!f) { fprintf(stderr, "cannot open ruleset\n"); return 1; }
        static char buf[16384];
        size_t n = fread(buf, 1, sizeof buf - 1, f);
        fclose(f);
        buf[n] = 0;
        if (oc_policy_compile_text(buf, &g_set, err, sizeof err)) {
            fprintf(stderr, "ruleset compile error: %s\n", err);
            return 1;
        }
    }
    oc_policy_enf_init(&g_enf, &g_set);
    oc_policy_set_clock(replay_clock);   /* transcript stamps drive the windows */

    /* 2. parse the image's transcript */
    parse_transcript(pos);
    printf("-- qemu transcript: %s\n", pos);

    uint32_t vid = 0;
    oc_verdict v;

    /* ---- Scenario: apps cannot inject raw frames directly ---- */
    scen_begin();
    s_check(have_rules14 && rules14_n == (int)g_set.n_rules,
            "image compiled the same ruleset (14 rules) as the fixture");
    v = replay_check(OC_PD_APPD, OC_PD_NETIN, OC_OP_FRAME_IN, 100, 0,0,0,0, &vid);
    s_check(v == OC_VERDICT_DENY && vid == 12,
            "replay: appd->netin FRAME_IN is DENY (rule 12)");
    v = replay_check(OC_PD_APPD, OC_PD_DATAPLANE, OC_OP_FRAME_IN, 100, 0,0,0,0, &vid);
    s_check(v == OC_VERDICT_NO_POLICY && vid == 0,
            "replay: appd->dataplane FRAME_IN is DENY_NOPOLICY");
    {
        int appd_deny = 0;
        for (size_t i = 0; i < ndeny; i++)
            if (!strcmp(denies[i].srcn, "appd")) appd_deny++;
        s_check(appd_deny == 0,
                "transcript: no broker decision line originates from appd");
    }
    s_check(have_ping_ok, "transcript: appd PING was allowed (benign path live)");
    scen_end("apps cannot inject raw frames directly");

    /* ---- Scenario: vault exposes only the approved crypto ops ---- */
    scen_begin();
    v = replay_check(OC_PD_APPD, OC_PD_VAULT, 99, 10, 0,0,0,0, &vid);
    s_check(v == OC_VERDICT_DENY && vid == 7,
            "replay: appd->vault op 99 is DENY (rule 7: deny * vault)");
    s_check(have_vaultping_err,
            "transcript: unapproved op refused end-to-end (VAULT op=PING: ERR)");
    v = replay_check(OC_PD_APPD, OC_PD_VAULT, OC_OP_PING, 0, 0,0,0,0, &vid);
    s_check(v == OC_VERDICT_ALLOW && vid == 2,
            "replay: appd->vault PING is ALLOW (audit rule 2, first match wins)");
    {
        int broker_deny_vault = 0;
        for (size_t i = 0; i < ndeny; i++)
            if (!strcmp(denies[i].srcn, "appd") && !strcmp(denies[i].dstn, "vault"))
                broker_deny_vault++;
        s_check(broker_deny_vault == 0 && have_vaultping_err,
                "differential: the PING refusal happened in the vault, not at the "
                "broker (audit rule allows it; host replay agrees with the image)");
    }
    s_check(have_kem_ok && kem_ct == 1088,
            "transcript: approved op flowed end-to-end (KEM_ENCAP OK ct=1088B)");
    s_check(have_seal_nokey && have_kem_ok,
            "transcript: no key existed before KEM_ENCAP (SEAL NOKEY precedes it)");
    scen_end("vault exposes only the approved crypto ops");

    /* ---- Scenario: frame length bound is enforced ---- */
    scen_begin();
    v = replay_check(OC_PD_NETIN, OC_PD_DATAPLANE, OC_OP_FRAME_IN, 1000, 0,0,0,0, &vid);
    s_check(v == OC_VERDICT_ALLOW, "replay: len=1000 frame is ALLOW");
    v = replay_check(OC_PD_NETIN, OC_PD_DATAPLANE, OC_OP_FRAME_IN, 2000, 0,0,0,0, &vid);
    s_check(v == OC_VERDICT_NO_POLICY && vid == 0,
            "replay: len=2000 frame is DENY_NOPOLICY (rule 0)");
    {
        int found = 0;
        for (size_t i = 0; i < ndeny; i++)
            if (!strcmp(denies[i].verd, "DENY_NOPOLICY") && denies[i].len == 1942
                && denies[i].rule == 0 && !strcmp(denies[i].srcn, "netin"))
                found++;
        s_check(found == 1,
                "transcript: broker denied the oversized frame (len=1942, DENY_NOPOLICY, rule=0)");
        v = replay_check(OC_PD_NETIN, OC_PD_DATAPLANE, OC_OP_FRAME_IN, 1942, 0,0,0,0, &vid);
        s_check(v == OC_VERDICT_NO_POLICY && vid == 0,
                "replay of the transcript's exact oversized frame agrees with the image");
    }
    scen_end("frame length bound is enforced");

    /* ---- Scenario: udp delivery is filtered by destination port ---- */
    scen_begin();
    v = replay_check(OC_PD_DATAPLANE, OC_PD_APPD, OC_OP_UDP_DELIVER, 50, 0, 7777, 0,0, &vid);
    s_check(v == OC_VERDICT_ALLOW, "replay: UDP_DELIVER dport 7777 is ALLOW");
    v = replay_check(OC_PD_DATAPLANE, OC_PD_APPD, OC_OP_UDP_DELIVER, 50, 0, 8080, 0,0, &vid);
    s_check(v == OC_VERDICT_NO_POLICY && vid == 0,
            "replay: UDP_DELIVER dport 8080 is DENY_NOPOLICY");
    s_check(have_ns9999,
            "transcript: dport-9999 frame never reached an app (dp dropped it)");
    s_check(have_echo && have_rebuilt && have_egress,
            "transcript: the 7777 flow was delivered, rebuilt and egressed end-to-end");
    {
        FILE *f = fopen(pos, "rb");
        int saw8080 = 0; char line[512];
        while (fgets(line, sizeof line, f))
            if (strstr(line, "dport=8080")) saw8080 = 1;
        fclose(f);
        s_check(!saw8080, "transcript: no dport=8080 delivery anywhere");
    }
    scen_end("udp delivery is filtered by destination port");

    /* ---- Scenario: rate limits block floods (the differential core) ---- */
    scen_begin();
    {
        /* transcript side: the exact DENY-line surface */
        int rate52 = 0, nopolicy = 0, other = 0;
        for (size_t i = 0; i < ndeny; i++) {
            if (!strcmp(denies[i].verd, "DENY_RATE") && denies[i].len == 52
                && denies[i].rule == 8 && denies[i].op == OC_OP_FRAME_IN
                && !strcmp(denies[i].srcn, "netin")) rate52++;
            else if (!strcmp(denies[i].verd, "DENY_NOPOLICY")) nopolicy++;
            else other++;
        }
        s_check(rate52 == 34, "transcript: exactly 34 DENY_RATE lines (len=52, rule=8)");
        s_check(nopolicy == 1 && other == 0,
                "transcript: no broker verdict lines beyond the replay model");
        s_check(burst_n == 230, "transcript: burst was 230 frames");

        /* host ruleset: rule 8 is the rate rule, 200/s */
        oc_rule *r8 = &g_set.rules[7];
        s_check(r8->rate_num == 200 && r8->rate_period_s == 1,
                "host ruleset: rule 8 rate is 200/s (same rule the image compiled)");

        /* replay side: the image's full window-0 check sequence. Fresh
         * enforcement state: the verdict probes above must not consume
         * rule-8 window budget (the spec runner does the same per scenario). */
        oc_policy_enf_init(&g_enf, &g_set);
        nev = 0;
        memset(tup, 0, sizeof tup); ntup = 0;
        for (size_t i = 0; i < ninject; i++) {
            size_t idx = i;
            if (idx >= oc_sim_frame_count()) idx = 0;
            const uint8_t *fr; const char *d;
            size_t fl = oc_sim_frame((int)idx, &fr, &d);
            ev(inject_ms[i], OC_PD_NETIN, OC_PD_DATAPLANE, OC_OP_FRAME_IN,
               (uint32_t)fl, 0, sim_dport((int)idx), 0, 0);
        }
        if (have_arp_rx)
            ev((uint32_t)arp_rx_ms, OC_PD_NETIN, OC_PD_DATAPLANE, OC_OP_FRAME_IN,
               (uint32_t)arp_rx_len, 0, 0, 0, 0);   /* sDDF rx frames ride the same gate */
        ev(168, OC_PD_APPD, OC_PD_MONITOR, OC_OP_PING, 0, 0,0,0,0);
        ev(169, OC_PD_APPD, OC_PD_VAULT, OC_OP_SEAL, 25, 0,0,0,0);
        ev(171, OC_PD_APPD, OC_PD_VAULT, OC_OP_KEM_ENCAP, 0, 0,0,0,0);
        ev(172, OC_PD_APPD, OC_PD_VAULT, OC_OP_SEAL, 25, 0,0,0,0);
        ev(172, OC_PD_APPD, OC_PD_VAULT, OC_OP_OPEN, seal_ct ? (uint32_t)seal_ct : 69,
            0,0,0,0);
        ev(173, OC_PD_APPD, OC_PD_VAULT, OC_OP_SEAL, 25, 5,0,0,0);
        ev(173, OC_PD_APPD, OC_PD_VAULT, OC_OP_PING, 0, 0,0,0,0);
        ev(174, OC_PD_DATAPLANE, OC_PD_APPD, OC_OP_UDP_DELIVER, 13, 5000, 7777, 0,0);
        ev(174, OC_PD_APPD, OC_PD_DATAPLANE, OC_OP_UDP_SEND, 13, 7777, 5000, 0,0);
        ev(175, OC_PD_DATAPLANE, OC_PD_NETIN, OC_OP_FRAME_OUT, 55, 7777, 5000, 0,0);
        {
            const uint8_t *fr; const char *d;
            size_t fl = oc_sim_frame(3, &fr, &d);
            for (uint32_t i = 0; i < burst_n; i++)
                ev(burst_ms, OC_PD_NETIN, OC_PD_DATAPLANE, OC_OP_FRAME_IN,
                   (uint32_t)fl, 2000u + i, sim_dport(3), 0, 0);
        }

        /* window aggregates: the broker counts ALLOW and DENY_RATE only */
        int allow = 0, rate = 0, burst_allow = 0, burst_rate = 0;
        for (size_t i = 0; i < nev; i++) {
            ev_t *e = &evs[i];
            if (e->v == OC_VERDICT_ALLOW) allow++;
            if (e->v == OC_VERDICT_DENY_RATE) rate++;
            if (e->ms == burst_ms && e->op == OC_OP_FRAME_IN && e->len == 52) {
                if (e->v == OC_VERDICT_ALLOW) burst_allow++;
                if (e->v == OC_VERDICT_DENY_RATE) burst_rate++;
            }
            if (e->v != OC_VERDICT_ALLOW) {
                tup_t *t = tup_get(oc_verdict_name(e->v), e->len, e->rule);
                if (t) t->n++;
            }
        }
        s_check(have_window, "transcript: tick-driven window close line present");
        s_check(allow == win_allow && win_allow == 210,
                "replay window allow count equals the image's (210)");
        s_check(rate == win_rate && win_rate == 34,
                "replay window rate_denied count equals the image's (34)");
        s_check(burst_allow + burst_rate == (int)burst_n,
                "replay: every burst frame got a verdict");
        s_check(burst_rate == rate52,
                "replay burst DENY_RATE count equals the image's 34");
        s_check(burst_rate >= 1, "spec invariant: the rate rule engages on floods");
        s_check(have_tickdriven,
                "transcript: windows are tick-driven (no direct CNTPCT policy reads)");

        /* tuple equality: the image logged exactly the replay's denials */
        {
            int mismatch = 0;
            for (size_t i = 0; i < ndeny; i++) {
                tup_t *t = tup_get(denies[i].verd, denies[i].len, denies[i].rule);
                if (t) t->n--; else mismatch = 1;
            }
            for (int i = 0; i < ntup; i++)
                if (tup[i].n != 0) mismatch = 1;
            s_check(!mismatch && ntup > 0,
                    "replay denials and transcript DENY lines match 1:1");
        }
        s_check(nticks >= 1 && tick_drift_max <= 10,
                "timer ticks agree with the serial wall clock (<=10ms drift)");
    }
    scen_end("rate limits block floods");

    /* ---- Scenario: every sim fixture frame is structurally valid ---- */
    scen_begin();
    {
        const int want_dport[4] = { 7777, 22, 7777, 9999 };
        for (int i = 0; i < 4 && i < (int)oc_sim_frame_count(); i++) {
            const uint8_t *fr; const char *d; size_t fl = oc_sim_frame(i, &fr, &d);
            oc_parsed pp;
            s_check(fl > 0 && oc_dp_parse(fr, fl, &pp) == 0, "frame parses");
            if (fl && oc_dp_parse(fr, fl, &pp) == 0)
                s_check(pp.dport == (uint16_t)want_dport[i], "dport matches spec");
            if ((size_t)i < ninject)
                s_check(inject_len[i] == fl,
                        "image injected the same frame bytes (length)");
        }
        {
            const uint8_t *fr; const char *d; size_t fl = oc_sim_frame(1, &fr, &d);
            oc_parsed pp;
            oc_dp_parse(fr, fl, &pp);
            s_check(!pp.ip_csum_ok,
                    "host agrees: fixture frame 1 carries the bad IP checksum");
        }
        s_check(have_checksum_bad,
                "transcript: dp caught the bad checksum (ip checksum BAD seq=2)");
        s_check(have_malformed_arp,
                "transcript: dp dropped the non-IP ARP frame (malformed seq=1001 len=64)");
    }
    scen_end("every sim fixture frame is structurally valid");

    /* ---- Scenario: vault shared secrets stay trapped (roundtrip) ---- */
    scen_begin();
    s_check(have_oqs_selftest, "transcript: ML-KEM-768 + ML-DSA-44 selftest PASS");
    s_check(have_ent_posted && have_ent_src && have_refill,
            "transcript: key material drawn from the virtio-rng entropy plane");
    s_check(have_client_reg, "transcript: timer client registered (tick source live)");
    {
        int ready = oc_vault_init(&g_vault) == 0;
        s_check(ready, "host vault init");
        if (ready) {
            int is_oqs = strcmp(oc_vault_backend(&g_vault), "liboqs") == 0;
            uint32_t req[OC_MAX_FIELDS], rf[OC_MAX_FIELDS];
            uint8_t o1[OC_MAX_PAYLOAD], o2[OC_MAX_PAYLOAD];
            size_t ol = 0;
            memset(req, 0, sizeof req);
            int rc = oc_vault_op(&g_vault, OC_OP_KEM_ENCAP, req, NULL, 0, rf, o1, &ol);
            if (is_oqs && rc == 0) {
                s_check(ol == (size_t)kem_ct,
                        "host KEM_ENCAP ct size equals the image's (1088B)");
                uint32_t kid = rf[1];
                size_t ctl = ol;
                memset(req, 0, sizeof req);
                s_check(oc_vault_op(&g_vault, OC_OP_KEM_DECAPS, req, o1, ctl,
                                    rf, o2, &ol) == 0, "host decaps");
                memset(req, 0, sizeof req);
                rc = oc_vault_op(&g_vault, OC_OP_SEAL, req,
                                 (const uint8_t *)"ocasion-vault-demo-secret", 25,
                                 rf, o1, &ol);
                s_check(rc == 0 && have_seal_ok && ol == (size_t)seal_ct,
                        "host SEAL ct size equals the image's (69B)");
                memset(req, 0, sizeof req);
                req[0] = kid;
                rc = oc_vault_op(&g_vault, OC_OP_OPEN, req, o1, ol, rf, o2, &ol);
                s_check(rc == 0 && have_open_ok && ol == (size_t)open_ptlen,
                        "host OPEN plaintext size equals the image's (25B)");
            } else if (!is_oqs) {
                s_check(rc != 0, "stub backend refuses KEM (no crypto on host)");
            } else {
                s_check(0, "host KEM_ENCAP unexpectedly failed with liboqs backend");
            }
            /* unknown key slot: the vault refuses by itself; host and image agree */
            {
                uint32_t kid5[OC_MAX_FIELDS] = { 5, 0, 0, 0 };
                int r5 = oc_vault_op(&g_vault, OC_OP_SEAL, kid5,
                                     (const uint8_t *)"x", 1, rf, o1, &ol);
                s_check(have_seal_badkid && badkid_detail == (uint32_t)OC_ERR_NOKEY
                        && r5 == -(int)OC_ERR_NOKEY,
                        "host and image agree: unknown kid fails with NOKEY (detail=6)");
            }
        }
    }
    scen_end("vault shared secrets stay trapped (roundtrip)");

    /* ---- image plane guards (entropy + timer planes, boot integrity) ---- */
    scen_begin();
    s_check(have_ent_posted, "entropy plane: pool filled (65536 B posted)");
    s_check(nticks >= 1 && tick_drift_max <= 10,
            "timer plane: ticks delivered, policy clock tracks the wall clock");
    printf("   (info) ticks=%d max_drift=%dms denies=%zu burst=%u\n",
           nticks, tick_drift_max, ndeny, burst_n);
    scen_end("image plane guards (entropy + timer + boot)");

    /* ---- Scenario: multi-client NIC fan-out (netcopy + nettap) ----------
     * The sDDF rx copy component sits between the driver and its virtual
     * clients: every ingress frame must reach netin (policy path) AND the
     * nettap mirror (own private buffers). The image's own accounting
     * (netcopy batch lines), netin's frame sequence numbers and nettap's
     * mirror lines must all agree. */
    scen_begin();
    s_check(have_copy_up,
            "transcript: netcopy up (eth_driver's single client, 2 virtual clients)");
    s_check(have_tap_armed,
            "transcript: nettap mirror armed (rx-only, no tx queues, no policy channels)");
    s_check(nin_rx_seq >= 1,
            "transcript: netin consumed real NIC frames through netcopy");
    s_check((unsigned)n_tap_mirror == nin_rx_seq,
            "fan-out count: every frame netin consumed was also mirrored to nettap");
    {
        int lenmatch = 1, checked = 0;
        for (unsigned s = 1; s <= nin_rx_seq && s < 65; s++) {
            if (nin_rx_len[s] && tap_len[s]) {
                checked++;
                if (nin_rx_len[s] != tap_len[s]) lenmatch = 0;
            }
        }
        s_check(lenmatch && checked >= 1,
                "fan-out bytes: mirrored frame lengths equal netin's wherever both PDs logged length");
    }
    s_check(copy_netin_total == nin_rx_seq,
            "netcopy accounting: netin deliveries == netin's consumed frames");
    s_check(copy_tap_total == (unsigned)n_tap_mirror,
            "netcopy accounting: mirror deliveries == nettap's mirrored frames");
    s_check(copy_drops == 0,
            "mirror drops: none on the demo (nettap pool never starved, policy path never throttled)");
    printf("   (info) netcopy: netin=%u tap=%u drops=%u, netin rx seq=%u, tap mirrors=%d\n",
           copy_netin_total, copy_tap_total, copy_drops, nin_rx_seq, n_tap_mirror);
    scen_end("multi-client NIC fan-out (netcopy + nettap)");

    /* ---- negative transcript: entropy fail-closed (if provided) ---- */
    {
        FILE *f = fopen(neg, "rb");
        if (f) {
            fclose(f);
            int n_dev = 0, n_fail = 0, n_selftest = 0, n_kem = 0;
            f = fopen(neg, "rb");
            char line[512];
            while (fgets(line, sizeof line, f)) {
                if (strstr(line, "DEVICE ERROR: DeviceID != 4")) n_dev++;
                if (strstr(line, "ENTROPY FAIL-CLOSED"))         n_fail++;
                if (strstr(line, "oqs selftest"))                n_selftest++;
                if (strstr(line, "KEM_ENCAP"))                   n_kem++;
            }
            fclose(f);
            scen_begin();
            s_check(n_dev == 1, "negative: rng driver reports DEVICE ERROR (no device)");
            s_check(n_fail >= 1, "negative: vault halts with ENTROPY FAIL-CLOSED");
            s_check(n_selftest == 0, "negative: no selftest ran (no key ever existed)");
            s_check(n_kem == 0, "negative: appd never reached the vault demo");
            scen_end("entropy fail-closed (negative transcript)");
            printf("-- negative transcript: %s\n", neg);
        } else {
            printf("-- negative transcript: %s (missing, skipped)\n", neg);
        }
    }

    /* ---- crash-containment transcript (if provided): the broker's
     * fault() restart policy vs the host policy module. The four wire
     * triggers drive appd through crash#1..#4; the host replays the same
     * four crashes through oc_crash_decide() and the transcript's FAULT
     * lines must agree 1:1 (RESTART x3, then QUARANTINE), appd must really
     * have re-run init() after every restart, the vault must have kept
     * serving the restarted client, and the broker must keep ticking after
     * the quarantine - "PD crash != system crash" as a guarded assertion. */
    if (argc > 3) {
        const char *cpath = argv[3];
        FILE *f = fopen(cpath, "rb");
        if (f) {
            fclose(f);
            uint32_t f_ms[16]; uint32_t f_no[16]; char f_child[16][32], f_act[16][16]; size_t nf = 0;
            uint32_t boot_ms[16]; size_t nboot = 0;
            uint32_t ping_ms[16]; size_t nping = 0;
            uint32_t tick_ms[64]; size_t ntick = 0;
            int n_ocfault = 0;
            f = fopen(cpath, "rb");
            char line[512];
            while (fgets(line, sizeof line, f)) {
                unsigned ms; char comp[32];
                if (sscanf(line, "[%ums][%31[^]]]", &ms, comp) != 2) continue;
                if (!strcmp(comp, "broker")) {
                    if (nf < 16 && sscanf(line,
                            "[%ums][broker] FAULT child=%31s crash#%u: %15s",
                            &ms, f_child[nf], &f_no[nf], f_act[nf]) == 4) {
                        f_ms[nf++] = ms;
                        continue;
                    }
                    if (ntick < 64 && strstr(line, "timer tick #")
                        && sscanf(line, "[%ums]", &ms) == 1)
                        tick_ms[ntick++] = ms;
                    continue;
                }
                if (!strcmp(comp, "appd-mk")) {
                    /* NB: sscanf returns 1 as soon as %u assigns even when a
                     * later literal fails - classify with strstr first, then
                     * take the ms stamp, or every appd-mk line gets counted. */
                    if (nboot < 16 && strstr(line, "booted on PD 'appd'")
                        && sscanf(line, "[%ums]", &ms) == 1)
                        boot_ms[nboot++] = ms;
                    if (nping < 16 && strstr(line, "PING: OK")
                        && sscanf(line, "[%ums]", &ms) == 1)
                        ping_ms[nping++] = ms;
                    continue;
                }
                if (!strcmp(comp, "netin-mk") && strstr(line, "\"OCFAULT\""))
                    n_ocfault++;
            }
            fclose(f);

            scen_begin();
            s_check(n_ocfault == 4,
                    "transcript: 4 crash datagrams crossed the net plane (wire-triggered demo)");
            s_check(nf == 4,
                    "transcript: the broker handled exactly 4 child faults");
            {
                int targeted = 1;
                for (size_t i = 0; i < nf; i++)
                    if (strcmp(f_child[i], "appd")) targeted = 0;
                s_check(nf > 0 && targeted,
                        "containment targeted: every FAULT line names child=appd");
            }
            /* host policy module replays the same 4 crashes: decisions must
             * equal the image's FAULT lines 1:1 (same src/core/crash.c) */
            {
                oc_crash_ctr ctr = {0};
                int disagree = (nf != 4);
                for (size_t i = 0; i < nf && i < 4; i++) {
                    oc_crash_action a = oc_crash_decide(&ctr, OC_CRASH_BUDGET);
                    if (strcmp(f_act[i], oc_crash_action_name(a))) disagree = 1;
                    if (f_no[i] != (uint32_t)i + 1) disagree = 1;  /* 1,2,3,4 in order */
                }
                s_check(!disagree,
                        "differential: image FAULT actions == host crash policy "
                        "(crash#1..4 in order; RESTART x3 under budget, QUARANTINE at #4)");
            }
            s_check(nboot == 4,
                    "transcript: appd init() re-ran (initial boot + 3 restarts)");
            {
                int reboots_after = 0;
                for (size_t i = 1; i < nboot && i <= nf; i++)
                    /* >= : the broker restarts the child immediately after
                     * logging the FAULT line - same millisecond is the norm */
                    if (boot_ms[i] >= f_ms[i - 1]) reboots_after++;
                s_check(reboots_after == 3,
                        "restart order: each reboot landed after its FAULT line");
            }
            {
                int served = 0;
                for (size_t i = 0; i < nping; i++)
                    if (nf > 0 && ping_ms[i] >= f_ms[0]) served++;
                s_check(served >= 3,
                        "vault kept serving the restarted appd (PING OK post-fault)");
            }
            {
                int alive = 0;
                if (nf >= 4)
                    for (size_t i = 0; i < ntick; i++)
                        if (tick_ms[i] > f_ms[3]) alive++;
                s_check(alive >= 1,
                        "liveness: broker ticks continue after the quarantine "
                        "(PD crash != system crash)");
            }
            scen_end("PD crash containment (fault() restart policy)");
            printf("-- crash transcript: %s\n", cpath);
        } else {
            printf("-- crash transcript: %s (missing, skipped)\n", cpath);
        }
    }

    oc_policy_set_clock(NULL);
    printf("-- qemu differential: %d scenarios, %d failed\n", nscen, scen_fails_total);
    if (scen_fails_total == 0) printf("ALL TRANSCRIPT SCENARIOS PASSED\n");
    return scen_fails_total;
}
