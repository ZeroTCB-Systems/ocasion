/*
 * test_ent_health.c - host unit tests for the DRBG hardening (health tests).
 *
 * Compiles the ACTUAL port/microkit/mk_entropy.c against fake_microkit.h
 * (same include set as `make microkit-sim`, but linked, not just
 * typechecked) and drives it end-to-end over a synthetic entropy pool:
 *
 *   positive: PRNG-filled pool -> init() succeeds -> random() produces
 *             distinct output, hook never fires, stats accumulate
 *   KAT:      the embedded OC_ENT_KAT_EXPECTED equals the recomputed
 *             reference (guards against a stale constant)
 *   mutations (each must halt via fail_closed with the right reason):
 *             - two consecutive identical noise blocks  -> repetition test
 *             - a 32 x same-byte noise block            -> stuck source
 *             - a window with one value over the cutoff -> APT
 *             - identical keystream blocks              -> DRBG output test
 *   primitives: direct detector calls incl. negative controls and the
 *             32-byte carry behaviour of the keystream test
 *   starvation: pool full -> drained -> continuation budget still enforced
 *
 * Halt observation: oc_ent_set_fail_hook() + setjmp; the hook longjmps so
 * the post-halt wfe loop is never entered on the host.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include "mk_entropy.h"

/* defined by mk_entropy.c itself; on target the microkit tool patches its
 * value to the pool mapping's vaddr - here the tests aim it at the fake */
extern uint64_t oc_reg_rng;

static int tests_run, tests_failed;

#define CHECK(cond, name) do { \
    tests_run++; \
    if (cond) { printf("   OK   %s\n", name); } \
    else      { printf("   FAIL %s\n", name); tests_failed++; } \
} while (0)

/* ---- halt interception --------------------------------------------------- */

static jmp_buf halt_env;
static char    halt_reason[256];
static int     halt_fired;

static void test_fail_hook(const char *why) {
    halt_fired = 1;
    snprintf(halt_reason, sizeof halt_reason, "%s", why ? why : "(null)");
    longjmp(halt_env, 1);
}

/* expect a halt from the call expression; leaves halt_reason set */
#define EXPECT_HALT(call, name) do { \
    halt_fired = 0; halt_reason[0] = 0; \
    oc_ent_set_fail_hook(test_fail_hook); \
    if (setjmp(halt_env) == 0) { call; oc_ent_set_fail_hook(NULL); \
        CHECK(0, name " (no halt!)"); } \
    else { oc_ent_set_fail_hook(NULL); CHECK(halt_fired, name); } \
} while (0)

/* ---- synthetic pool ------------------------------------------------------ */

static oc_rng_pool_t spool;                    /* 64 KiB+ header, host bss */

static uint64_t xs_state;
static uint64_t xs_next(void) {                /* xorshift64* test PRNG */
    xs_state ^= xs_state >> 12;
    xs_state ^= xs_state << 25;
    xs_state ^= xs_state >> 27;
    return xs_state * 0x2545F4914F6CDD1DULL;
}

static void pool_fill_random(uint64_t seed) {  /* fill + present to the vault */
    memset(&spool, 0, sizeof spool);
    spool.magic = OC_RNG_POOL_MAGIC;
    spool.ready = 1;
    spool.size  = OC_RNG_POOL_DATA;
    xs_state = seed ? seed : 0x9e3779b97f4a7c15ULL;
    uint8_t *d = (uint8_t *)spool.data;
    for (size_t i = 0; i < OC_RNG_POOL_DATA; i += 8) {
        uint64_t v = xs_next();
        memcpy(d + i, &v, (OC_RNG_POOL_DATA - i) < 8 ? (size_t)(OC_RNG_POOL_DATA - i) : 8);
    }
    spool.wptr = OC_RNG_POOL_DATA;             /* all bytes available */
    spool.rptr = 0;
}

static void pool_arm(void) {                   /* point the vault at the pool */
    oc_reg_rng = (uint64_t)(uintptr_t)&spool;
}

/* ---- cases ---------------------------------------------------------------- */

static void test_kat_constant(void) {
    uint8_t ref[32];
    static const uint8_t embedded[32] = OC_ENT_KAT_EXPECTED;
    oc_ent_kat_reference(ref);
    CHECK(memcmp(ref, embedded, 32) == 0,
          "KAT: embedded vector matches recomputed construction");
}

static void test_init_positive(void) {
    pool_fill_random(0x123456789abcdef0ULL);
    pool_arm();
    oc_ent_health_reset();
    CHECK(oc_ent_init() == 0, "init: PRNG-filled pool passes startup tests");

    uint8_t a[64], b[64];
    oc_ent_random(a, sizeof a);
    oc_ent_random(b, sizeof b);
    CHECK(memcmp(a, b, sizeof a) != 0, "random: consecutive outputs differ");
    uint8_t zero[64] = {0};
    CHECK(memcmp(a, zero, sizeof a) != 0, "random: output is not all-zero");

    uint32_t rb, ac, kb;
    oc_ent_health_stats(&rb, &ac, &kb);
    CHECK(rb >= 128, "stats: startup raw blocks counted (>= 128)");
    CHECK(ac >= 3,   "stats: APT windows checked (startup fill + 2 folds)");
    CHECK(kb >= 4,   "stats: keystream blocks compared (>= 4)");
}

static void test_mutation_rep(void) {
    pool_fill_random(0x0badc0ffee123456ULL);
    memcpy(spool.data + 32, spool.data, 32);       /* block1 := block0 */
    pool_arm();
    EXPECT_HALT((void)oc_ent_init(),
                "mutation: identical consecutive noise blocks -> halt");
    CHECK(strstr(halt_reason, "repetition test failed") != NULL,
          "mutation: halt reason names the repetition test");
}

static void test_mutation_stuck(void) {
    pool_fill_random(0x0badc0ffee654321ULL);
    memset(spool.data, 0x5a, 4096);                /* whole window stuck */
    pool_arm();
    EXPECT_HALT((void)oc_ent_init(),
                "mutation: stuck source (32 identical bytes) -> halt");
    CHECK(strstr(halt_reason, "stuck source") != NULL,
          "mutation: halt reason names the stuck-source run test");
}

static void test_mutation_apt(void) {
    /* no run, no repeat: 7-value cycle, but one value appears ~585 >= cutoff */
    pool_fill_random(0xfeedface11111111ULL);
    for (uint32_t i = 0; i < OC_ENT_APT_WINDOW; i++)
        spool.data[i] = (uint8_t)((i % 7) + 1);
    pool_arm();
    EXPECT_HALT((void)oc_ent_init(),
                "mutation: APT window with value over cutoff -> halt");
    CHECK(strstr(halt_reason, "adaptive proportion test failed") != NULL,
          "mutation: halt reason names the adaptive proportion test");
}

static void test_mutation_ks(void) {
    /* positive steady state first, then feed an identical keystream block
     * pair through the primitive. The runtime call site in oc_ent_random
     * maps exactly this -1 to fail_closed; reaching it live would require
     * the construction itself to break (key+nonce repeat), which is the
     * failure mode this detector exists for - so the mutation is asserted
     * at the detector boundary, like the other primitives. */
    pool_fill_random(0xabcdef0123456789ULL);
    pool_arm();
    oc_ent_health_reset();
    if (oc_ent_init() != 0) { CHECK(0, "ks mutation: init should pass"); return; }
    uint8_t blk[32];
    memset(blk, 0x77, sizeof blk);
    CHECK(oc_ent_health_ks32(blk, sizeof blk) == 0, "ks primitive: first block accepted");
    CHECK(oc_ent_health_ks32(blk, sizeof blk) == -1, "mutation: repeated keystream block detected");
    uint32_t kb = 0;
    oc_ent_health_stats(NULL, NULL, &kb);
    CHECK(kb == 2, "ks mutation: both blocks were compared");
}

static void test_primitives(void) {
    uint8_t blk[32], blk2[32];
    for (uint32_t i = 0; i < 32; i++) blk[i] = (uint8_t)(i * 3 + 1);
    memcpy(blk2, blk, 32);
    blk2[31] ^= 1;

    oc_ent_health_reset();
    CHECK(oc_ent_health_run32(blk) == 0, "run primitive: varied block passes");
    memset(blk, 0x41, 32);
    CHECK(oc_ent_health_run32(blk) == -1, "run primitive: 32 x 0x41 rejected");
    CHECK(oc_ent_health_run32((uint8_t[32]){0}) == -1, "run primitive: 32 x 0x00 rejected");

    oc_ent_health_reset();
    CHECK(oc_ent_health_rep32(blk2) == 0, "rep primitive: first block accepted");
    CHECK(oc_ent_health_rep32(blk2) == -1, "rep primitive: identical block rejected");
    blk2[0] ^= 1;
    CHECK(oc_ent_health_rep32(blk2) == 0, "rep primitive: 1-bit change accepted");

    /* APT negative control: uniform window (counts ~16) passes */
    oc_ent_health_reset();
    xs_state = 0xa17c0e9d5eedULL;                  /* uniform PRNG stream */
    for (uint32_t i = 0; i < OC_ENT_APT_WINDOW; i += 32) {
        uint8_t w[32];
        for (int j = 0; j < 32; j++) w[j] = (uint8_t)xs_next();
        if (oc_ent_health_apt32(w) != 0) break;
    }
    uint32_t ac = 0;
    oc_ent_health_stats(NULL, &ac, NULL);
    CHECK(ac >= 1, "APT primitive: uniform PRNG window passes (window checked)");

    /* keystream carry: 3 feeds of 21 bytes -> exactly 1 full block compared
     * (bytes 0..31), 31 bytes still riding in the carry buffer */
    oc_ent_health_reset();
    uint8_t k1[21], k2[21], k3[21];
    for (int i = 0; i < 21; i++) { k1[i] = (uint8_t)i; k2[i] = (uint8_t)(i + 21); k3[i] = (uint8_t)(i + 42); }
    CHECK(oc_ent_health_ks32(k1, 21) == 0, "ks carry: feed 1/3 (21 B)");
    CHECK(oc_ent_health_ks32(k2, 21) == 0, "ks carry: feed 2/3 completes block #1");
    CHECK(oc_ent_health_ks32(k3, 21) == 0, "ks carry: feed 3/3 (31 B ride in carry)");
    uint32_t kb = 0;
    oc_ent_health_stats(NULL, NULL, &kb);
    CHECK(kb == 1, "ks carry: exactly 1 block compared for 63 B");
}

static void test_steady_state_drain(void) {
    /* steady state: init then drain far past the startup window - the
     * continuous tests must never false-positive on PRNG-looking noise */
    pool_fill_random(0x5555555555555555ULL);
    pool_arm();
    oc_ent_health_reset();
    if (oc_ent_init() != 0) { CHECK(0, "steady: init should pass"); return; }
    halt_fired = 0; halt_reason[0] = 0;
    oc_ent_set_fail_hook(test_fail_hook);
    if (setjmp(halt_env) == 0) {
        uint8_t buf[128];
        for (int i = 0; i < 200; i++) oc_ent_random(buf, sizeof buf);
        oc_ent_set_fail_hook(NULL);
        CHECK(1, "steady: 25600 B drawn, continuous tests silent");
    } else {
        oc_ent_set_fail_hook(NULL);
        CHECK(0, "steady: continuous tests false-fired");
    }
}

static void test_starvation_budget(void) {
    /* pool present but finite: draw past all of it -> deterministic
     * continuation branch; the 1 MiB budget must still halt */
    pool_fill_random(0xdeadbeefcafebabeULL);
    pool_arm();
    oc_ent_health_reset();
    if (oc_ent_init() != 0) { CHECK(0, "starve: init should pass"); return; }
    uint8_t *big = malloc(1u << 20);
    CHECK(big != NULL, "starve: scratch allocated");
    if (!big) return;
    halt_fired = 0; halt_reason[0] = 0;
    oc_ent_set_fail_hook(test_fail_hook);
    if (setjmp(halt_env) == 0) {
        /* consume the pool in 4 KiB chunks (32 fresh bytes per call while
         * they last), then ride the capped deterministic-continuation
         * branch until the 1 MiB budget fires */
        for (int i = 0; i < 5000 && !halt_fired; i++) oc_ent_random(big, 4096);
        oc_ent_set_fail_hook(NULL);
        CHECK(0, "starve: budget did not fire (unexpected)");
    } else {
        oc_ent_set_fail_hook(NULL);
        CHECK(strstr(halt_reason, "continuation budget") != NULL,
              "starve: 1 MiB continuation budget enforced");
    }
    free(big);
}

int main(void) {
    printf("=== test_ent_health (DRBG hardening: health tests + KAT) ===\n");

    test_kat_constant();
    test_init_positive();
    test_mutation_rep();
    test_mutation_stuck();
    test_mutation_apt();
    test_mutation_ks();
    test_primitives();
    test_steady_state_drain();
    test_starvation_budget();

    printf("=== %d checks, %d failed ===\n", tests_run, tests_failed);
    return tests_failed ? 1 : 0;
}
