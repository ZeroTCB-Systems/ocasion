/* test_ipc_e2e.c - real cross-process IPC: child PD pushes via shm ring,
 * parent (monitor role) enforces policy and replies. Verifies verdict
 * accounting, spoof rejection and reply routing with real channels. */
#include "common.h"
#include "ocasion.h"
#include "src/core/policy.h"
#include "src/core/log.h"
#include "src/rt/transport.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

#define RUN "e2etest"
#define NPING 400
#define NDENY 100

static int run_child(void) {
    oc_channel *up, *down;
    if (oc_shm_attach(RUN, "up_appd", &up)) return 2;
    if (oc_shm_attach(RUN, "down_appd", &down)) return 2;
    static uint8_t pay[OC_MAX_PAYLOAD];
    int replies = 0;
    for (int i = 0; i < NPING + NDENY; i++) {
        uint32_t dst = i < NPING ? OC_PD_MONITOR : OC_PD_NETIN;
        uint32_t op  = i < NPING ? OC_OP_PING : OC_OP_FRAME_IN;
        oc_msg_hdr h = oc_msg_new(OC_PD_APPD, dst, op, (uint32_t)(i + 1), 4);
        memcpy(pay, "abcd", 4);
        while (!oc_ring_push(up, &h, pay)) usleep(100);
        /* read one reply per PING */
        if (i < NPING) {
            oc_msg_hdr r;
            uint32_t len;
            for (;;) {
                if (oc_ring_pop(down, &r, pay, &len)) {
                    if (r.op == OC_OP_PING && r.seq == h.seq + 1) { replies++; break; }
                    continue;
                }
                usleep(50);
            }
        }
    }
    return replies == NPING ? 0 : 1;
}

int main(void) {
    oc_policy_set set;
    char err[192];
    FILE *f = fopen("tests/fixtures/rules_baseline.policy", "rb");
    CHECK(f != NULL);
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    char *text = malloc((size_t)n + 1);
    size_t got = fread(text, 1, (size_t)n, f);
    fclose(f);
    text[got] = 0;
    CHECK(oc_policy_compile_text(text, &set, err, sizeof err) == 0);
    free(text);
    oc_policy_enf e;
    oc_policy_enf_init(&e, &set);

    oc_channel *up, *down;
    oc_shm_close(RUN, "up_appd", 1);
    oc_shm_close(RUN, "down_appd", 1);
    CHECK(oc_shm_create(RUN, "up_appd", &up) == 0);
    CHECK(oc_shm_create(RUN, "down_appd", &down) == 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) _exit(run_child());

    /* monitor role: pop, policy-check, route replies */
    oc_msg_hdr h;
    static uint8_t pay[OC_MAX_PAYLOAD];
    uint32_t len, allow = 0, deny = 0, spoof = 0;
    int expect = NPING + NDENY;
    while (allow + deny < (uint32_t)expect) {
        while (oc_ring_pop(up, &h, pay, &len)) {
            if (h.magic != OC_MSG_MAGIC) { spoof++; continue; }
            if (h.src != OC_PD_APPD) { spoof++; continue; }
            uint32_t rid = 0;
            uint32_t f4[OC_MAX_FIELDS] = {0, 0, 0, 0};
            oc_verdict v = oc_policy_check(&e, h.src, h.dst, h.op, h.len, f4, &rid);
            if (v == OC_VERDICT_ALLOW) {
                allow++;
                if (h.dst == OC_PD_MONITOR && h.op == OC_OP_PING) {
                    oc_msg_hdr rep = h;
                    rep.src = OC_PD_MONITOR;
                    rep.seq = h.seq + 1;
                    oc_ring_push(down, &rep, NULL);
                }
            } else {
                deny++;
            }
        }
        usleep(100);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK(allow == NPING);
    CHECK(deny == NDENY);
    CHECK(spoof == 0);
    CHECK(e.stat_allow == NPING);
    CHECK(e.stat_deny + e.stat_nopolicy == NDENY);
    CHECK(atomic_load(&up->ring.pushed) == (uint64_t)NPING + NDENY);
    CHECK(atomic_load(&down->ring.popped) == NPING);

    oc_shm_close(RUN, "up_appd", 1);
    oc_shm_close(RUN, "down_appd", 1);

    return TEST_RESULT("test_ipc_e2e");
}
