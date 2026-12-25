/* pd_appd.c - isolated application PD: demo sequence, echo, bench */
#include "pd_common.h"
#include "../core/dp.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static uint64_t echoed, delivered;

static const char *perr(int32_t st) {
    switch (st) {
    case OC_OK: return "ok";
    case OC_ERR_BUSY: return "BUSY (fault injected)";
    case OC_ERR_NOCRYPTO: return "no crypto backend";
    case OC_ERR_NOKEY: return "no such key";
    default: return "error";
    }
}

/* ---- demo sequence (runs once, blocking round-trips) ------------------- */
static int req_vault(oc_ctx *c, uint32_t op, const uint32_t *f,
                     const void *pay, uint32_t len,
                     uint32_t rf[OC_MAX_FIELDS], uint8_t out[OC_MAX_PAYLOAD],
                     uint32_t *outlen) {
    uint32_t f4[OC_MAX_FIELDS] = {0, 0, 0, 0};
    if (f) for (int i = 0; i < OC_MAX_FIELDS; i++) f4[i] = f[i];
    oc_msg_hdr h;
    for (int attempt = 0; attempt < 3; attempt++) {
        oc_pd_send(c, OC_PD_VAULT, op, f4, pay, len);
        if (oc_pd_wait_reply(c, op, c->seq, &h, out, outlen)) return -1;
        for (int i = 0; i < OC_MAX_FIELDS; i++) rf[i] = h.fields[i];
        if (rf[0] == OC_ERR_BUSY) {
            oc_log("appd", "vault BUSY (fault injected) - retrying");
            continue;                       /* fail-safe: retry, do not give up */
        }
        return 0;
    }
    return 0;                               /* caller sees rf[0] != OC_OK */
}

static void demo_vault(oc_ctx *c) {
    uint32_t rf[OC_MAX_FIELDS];
    uint8_t out[OC_MAX_PAYLOAD], out2[OC_MAX_PAYLOAD];
    uint32_t olen;

    oc_log("appd", "vault demo: public key fetch");
    if (req_vault(c, OC_OP_PK_GET, NULL, NULL, 0, rf, out, &olen)) {
        oc_log("appd", "PK_GET failed (timeout)"); return;
    }
    if (rf[0] != OC_OK) { oc_log("appd", "PK_GET: %s", perr((int32_t)rf[0])); return; }
    char hex[96];
    oc_hex1(hex, sizeof hex, out, 8);
    oc_log("appd", "ml_dsa pk[0..7]=%s (sk stays in vault)", hex);

    oc_log("appd", "vault demo: ML-KEM-768 encaps/decaps + seal/open");
    if (req_vault(c, OC_OP_KEM_ENCAP, NULL, NULL, 0, rf, out, &olen)) return;
    if (rf[0] != OC_OK) { oc_log("appd", "KEM_ENCAP: %s", perr((int32_t)rf[0])); return; }
    uint32_t kid = rf[1];
    uint32_t ctlen = olen;
    oc_log("appd", "encaps: ct=%uB key_id=%u (ss trapped in vault)", ctlen, kid);

    if (req_vault(c, OC_OP_KEM_DECAPS, NULL, out, ctlen, rf, out2, &olen)) return;
    if (rf[0] != OC_OK) { oc_log("appd", "KEM_DECAPS: %s", perr((int32_t)rf[0])); return; }
    uint32_t kid2 = rf[1];
    oc_log("appd", "decaps: key_id=%u (independent derivation)", kid2);

    const char *secret = "ocasion-secret-123";
    uint32_t fseal[OC_MAX_FIELDS] = { kid, 0, 0, 0 };
    if (req_vault(c, OC_OP_SEAL, fseal, secret, strlen(secret), rf, out, &olen)) return;
    if (rf[0] != OC_OK) { oc_log("appd", "SEAL: %s", perr((int32_t)rf[0])); return; }
    oc_log("appd", "sealed: %uB (nonce+ct+tag)", olen);

    uint32_t fopen_[OC_MAX_FIELDS] = { kid, 0, 0, 0 };
    if (req_vault(c, OC_OP_OPEN, fopen_, out, olen, rf, out2, &olen)) return;
    if (rf[0] != OC_OK) { oc_log("appd", "OPEN: %s", perr((int32_t)rf[0])); return; }
    int ok1 = (olen == strlen(secret) && memcmp(out2, secret, olen) == 0);

    uint32_t fseal2[OC_MAX_FIELDS] = { kid2, 0, 0, 0 };
    if (req_vault(c, OC_OP_SEAL, fseal2, secret, strlen(secret), rf, out, &olen)) return;
    uint32_t f2[OC_MAX_FIELDS] = { kid2, 0, 0, 0 };
    if (rf[0] == OC_OK && req_vault(c, OC_OP_OPEN, f2, out, olen, rf, out2, &olen) == 0
        && rf[0] == OC_OK)
        ok1 = ok1 && (olen == strlen(secret) && memcmp(out2, secret, olen) == 0);
    else ok1 = 0;
    oc_log("appd", "seal/open roundtrip both key ids: %s", ok1 ? "PASS" : "FAIL");

    oc_log("appd", "vault demo: sign/verify");
    const char *msg = "ocasion-demo-msg";
    if (req_vault(c, OC_OP_SIGN, NULL, msg, strlen(msg), rf, out, &olen)) return;
    if (rf[0] != OC_OK) { oc_log("appd", "SIGN: %s", perr((int32_t)rf[0])); return; }
    uint8_t sigmsg[OC_MAX_PAYLOAD];
    uint32_t siglen = olen;
    memcpy(sigmsg, out, siglen);
    memcpy(sigmsg + siglen, msg, strlen(msg));
    if (req_vault(c, OC_OP_VERIFY, NULL, sigmsg, siglen + (uint32_t)strlen(msg), rf, out2, &olen)) return;
    oc_log("appd", "verify genuine: %s (f1=%u)", rf[1] ? "PASS" : "FAIL", rf[1]);
    memcpy(sigmsg, out, siglen);
    sigmsg[0] ^= 1;
    if (req_vault(c, OC_OP_VERIFY, NULL, sigmsg, siglen + (uint32_t)strlen(msg), rf, out2, &olen)) return;
    oc_log("appd", "verify tampered: %s (f1=%u)", rf[1] == 0 ? "PASS" : "FAIL", rf[1]);
}

static void demo_policy_query(oc_ctx *c) {
    oc_log("appd", "policy query: may appd send FRAME_IN to netin?");
    uint32_t q[8] = { OC_PD_APPD, OC_PD_NETIN, OC_OP_FRAME_IN, 100, 0, 0, 0, 0 };
    oc_pd_send(c, OC_PD_POLICY, OC_OP_POLICY_QUERY, NULL, q, sizeof q);
    oc_msg_hdr h;
    uint8_t pay[OC_MAX_PAYLOAD];
    uint32_t len;
    if (oc_pd_wait_reply(c, OC_OP_POLICY_QUERY, c->seq, &h, pay, &len)) {
        oc_log("appd", "query timeout"); return;
    }
    uint32_t verdict = h.fields[0];    /* carried in fields[0], payload empty */
    oc_log("appd", "verdict=%s -> %s",
           oc_verdict_name((oc_verdict)verdict),
           verdict != OC_VERDICT_ALLOW ? "PASS" : "FAIL");
}

static void demo_bench(oc_ctx *c) {
    long n = c->bench > 0 ? c->bench : 20000;
    oc_log("appd", "bench: %ld PING round-trips appd->monitor (policy-checked)", n);
    uint32_t f4[OC_MAX_FIELDS] = {0, 0, 0, 0};
    oc_msg_hdr h;
    uint8_t pay[OC_MAX_PAYLOAD];
    uint32_t len;
    uint32_t t0 = oc_now_ms();
    for (long i = 0; i < n; i++) {
        oc_pd_send(c, OC_PD_MONITOR, OC_OP_PING, f4, NULL, 0);
        if (oc_pd_wait_reply(c, OC_OP_PING, c->seq, &h, pay, &len)) {
            oc_log("appd", "bench aborted: timeout at %ld", i);
            return;
        }
    }
    uint32_t dt = oc_now_ms() - t0;
    double rate = dt ? (double)n * 1000.0 / dt : 0;
    oc_log("appd", "bench: %ld round-trips in %u ms -> %.0f msgs/s", n, dt, rate);
}

static void demo_echo(oc_ctx *c) {
    oc_log("appd", "echo self-test: ECHO_REQ appd->appd via monitor+policy");
    uint32_t f4[OC_MAX_FIELDS] = {0, 0, 0, 0};
    const char *m = "echo-payload";
    oc_pd_send(c, OC_PD_APPD, OC_OP_ECHO_REQ, f4, m, (uint32_t)strlen(m));
    uint32_t deadline = oc_now_ms() + 4000;
    oc_msg_hdr h;
    uint8_t pay[OC_MAX_PAYLOAD];
    uint32_t len;
    for (;;) {
        while (oc_ring_pop(c->down, &h, pay, &len)) {
            /* our own request bounces back through monitor: serve it inline */
            if ((oc_op)h.op == OC_OP_ECHO_REQ) {
                oc_pd_reply(c, &h, OC_OP_ECHO_RSP, h.fields, pay, len);
                echoed++;
                continue;
            }
            if ((oc_op)h.op == OC_OP_ECHO_RSP && h.seq == c->seq) {
                oc_log("appd", "echo roundtrip: %s (%uB)",
                       (len == strlen(m) && !memcmp(pay, m, len)) ? "PASS" : "FAIL", len);
                return;
            }
            oc_pd_park(&h, pay, len);   /* keep UDP_DELIVERs for the main loop */
        }
        if (oc_now_ms() > deadline) { oc_log("appd", "echo timeout"); return; }
        usleep(100);
    }
}

static void handle_udp_deliver(oc_ctx *c, const oc_msg_hdr *h,
                               const uint8_t *pay, uint32_t len) {
    delivered++;
    char txt[64];
    size_t show = len < 32 ? len : 32;
    memcpy(txt, pay, show);
    txt[show] = 0;
    oc_log("appd", "UDP_DELIVER port %u->%u: '%s' (%uB)", h->fields[0], h->fields[1], txt, len);
    /* echo back through the dataplane */
    uint32_t f4[OC_MAX_FIELDS] = { h->fields[1], h->fields[0], h->fields[3], h->fields[2] };
    const char *reply = "echo-ocasion";
    oc_pd_send(c, OC_PD_DATAPLANE, OC_OP_UDP_SEND, f4, reply, (uint32_t)strlen(reply));
}

int oc_pd_run(oc_ctx *c) {
    oc_msg_hdr h;
    uint8_t pay[OC_MAX_PAYLOAD];
    uint32_t len;

    int done_sent = 0;
    uint32_t loop_start = oc_now_ms();
    if (c->demo) {
        usleep(300000);          /* let monitor + peers finish boot */
        demo_vault(c);
        demo_bench(c);
        demo_echo(c);
        demo_policy_query(c);
        /* frames injected while demo ran are still queued: let the echo
         * path run first (egress proof), then report DONE */
        usleep(400000);
    }

    for (;;) {
        while (oc_pd_pop(c, &h, pay, &len)) {
            switch ((oc_op)h.op) {
            case OC_OP_UDP_DELIVER: handle_udp_deliver(c, &h, pay, len); break;
            case OC_OP_ECHO_REQ:
                oc_pd_reply(c, &h, OC_OP_ECHO_RSP, h.fields, pay, len);
                echoed++;
                break;
            case OC_OP_SHUTDOWN:
                oc_log("appd", "exit: delivered=%llu echoed=%llu",
                       (unsigned long long)delivered, (unsigned long long)echoed);
                return 0;
            default: break;
            }
        }
        if (c->demo && !done_sent && oc_now_ms() - loop_start > 400) {
            uint32_t f4[OC_MAX_FIELDS] = {0, 0, 0, 0};
            oc_pd_send(c, OC_PD_MONITOR, OC_OP_DONE, f4, NULL, 0);
            done_sent = 1;
            oc_log("appd", "demo complete: UDP echoes handled, reporting DONE");
        }
        usleep(200);
    }
}
