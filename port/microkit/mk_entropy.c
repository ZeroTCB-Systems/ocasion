/*
 * mk_entropy.c - vault-side production entropy: pool consumer + DRBG +
 * FIPS-style health tests.
 *
 * Replaces the CNTPCT-seeded xorshift64* demo PRNG that occ_random()
 * (oc_crypto_oqs.c) installed for OQS_randombytes_custom_algorithm. The
 * chain is now:
 *
 *   QEMU rng-builtin (host getrandom)
 *     -> virtio-rng device (virtio-mmio bus.1)
 *     -> rng_driver PD (pd_rng_driver_mk.c, sole device owner)
 *     -> region_rng_pool SPSC byte ring (this header struct)
 *     -> [this file] health tests -> extract-then-expand DRBG -> OQS_randombytes
 *
 * DRBG construction (NOT a validated SP 800-90A generator - documented in
 * ENTROPY_PORT.md): every generate() call first folds >=32 fresh pool bytes
 * into the key with SHA-256 (key = SHA256(key || fresh || gen_index)), then
 * expands with the in-tree RFC 8439 ChaCha20 (occ_chacha20_xor) over a
 * zeroed buffer, with a per-call nonce derived as
 * SHA256(domain || key || gen_index)[0..12). gen_index increments on every
 * key change, so keystreams never repeat even without fresh entropy.
 *
 * Health tests (DRBG hardening item; SP 800-90B-style, fail-closed):
 *
 *   STARTUP (oc_ent_init, before any key material exists):
 *     - noise source sanity over the first 4096 raw pool bytes:
 *         run test  - a 32-byte block of 32 identical bytes (stuck source)
 *         repetition test - two consecutive 32-byte blocks equal
 *         adaptive proportion test - any byte value reaching 45 occurrences
 *             in the 4096-byte rolling window; cutoff computed exactly with
 *             the SP 800-90B alpha = 2^-20 budget applied to the whole test
 *             (union over the 256 window values): smallest c with
 *             1-(1-tail(c))^256 <= 2^-20, X ~ Binom(4096, 1/256) -
 *             tail(45) = 1.986e-09 -> P_window = 5.08e-07 <= 2^-20; c = 44
 *             still exceeds it (1.46e-06)
 *     - construction known-answer test: the rekey/nonce/expand chain run on
 *       a fixed test context must reproduce the embedded OC_ENT_KAT_EXPECTED
 *       vector (regenerate with scripts/gen_kat.c if the construction ever
 *       changes; tests/test_ent_health.c guards the constant against drift).
 *
 *   CONTINUOUS (every oc_ent_random call):
 *     - the raw 32-byte fold block passes run + repetition + APT BEFORE it
 *       is folded into the key (the APT window rolls across the whole raw
 *       stream, startup window included);
 *     - the DRBG keystream is fed through a 32-byte block comparator: two
 *       consecutive keystream blocks equal = catastrophic failure (would
 *       mean key+nonce repetition) -> halt.
 *
 *   A failure anywhere calls fail_closed(): log + halt the vault PD. There
 *   is deliberately NO fallback (no CNTPCT, no degraded mode). Host unit
 *   tests install oc_ent_set_fail_hook() to observe the halt instead of
 *   spinning; on target the hook is NULL and the vault sleeps in wfe.
 *
 * Fail-closed posture (the whole point of this file):
 *   - pool invalid or starved beyond a bounded spin+retry window -> vault
 *     halts (log + wfe). Key generation NEVER proceeds on fallback entropy.
 *   - deterministic continuation without fresh entropy is capped: more than
 *     OC_RNG_NOENTROPY_LIMIT bytes expanded since the last successful fold
 *     -> vault halts. (Linux-kernel-style starvation budget; unreachable
 *     with rng-builtin, meaningful on a slow real hwrng.)
 *   - CNTPCT appears NOWHERE in this file. The only remaining counter read
 *     in the image is oc_log() timestamps (diagnostics, see PORT_NOTES.md).
 */
#include "mk_common.h"
#include "mk_entropy.h"
#include "src/core/log.h"
#include "src/core/fault.h"
#include "src/crypto/sha256.h"
#include "src/crypto/oc_crypto.h"
#include <string.h>

/* spin budget: fast path never reaches it (driver fills within microseconds
 * of the notify); on a dead/slow device each 1024 iterations re-notifies the
 * driver, and the budget as a whole is a fail-closed bound, not a timeout in
 * seconds (no wall clock is used anywhere here). */
#define OC_RNG_SPIN_MAX       20000000u
#define OC_RNG_SPIN_NOTIFY    1024u

/* deterministic-continuation budget (bytes expanded with no entropy fold) */
#define OC_RNG_NOENTROPY_LIMIT (1024u * 1024u)

uint64_t oc_reg_rng;             /* patched by the microkit tool (setvar_vaddr) */

static oc_rng_pool_t *pool;
static int   inited;

static oc_drbg_ctx_t drbg;          /* runtime key + gen_index (KAT uses a local ctx) */
static uint32_t bytes_from_pool;
static uint32_t bytes_generated;
static uint32_t bytes_since_entropy;
static uint32_t noent_calls;

/* ---- health-test state (see header for the public surface) -------------- */

static uint8_t  prev_raw[OC_ENT_HEALTH_UNIT];
static int      have_prev_raw;
static uint8_t  prev_ks[OC_ENT_HEALTH_UNIT];
static int      have_prev_ks;
static uint32_t ks_fill;
static uint8_t  ks_carry[OC_ENT_HEALTH_UNIT];

static uint32_t apt_counts[256];    /* histogram over the rolling window */
static uint8_t  apt_ring[OC_ENT_APT_WINDOW];
static uint32_t apt_head;           /* index of the oldest window byte */
static uint32_t apt_fill;           /* bytes in window (<= OC_ENT_APT_WINDOW) */

static uint32_t stat_raw_blocks;    /* raw blocks through rep test */
static uint32_t stat_apt_checks;    /* APT window checks performed */
static uint32_t stat_ks_blocks;     /* keystream blocks compared */

static void (*fail_hook)(const char *why);   /* host tests only; NULL on target */

/* compiler barrier: same-hart PDs, cached mapping; program order suffices,
 * only compiler reordering must be stopped (see header comment) */
static inline void oc_mb(void) { __asm__ volatile ("" ::: "memory"); }

static void fail_closed(const char *why) {
    oc_log("vault-mk", "ENTROPY FAIL-CLOSED: %s", why);
    oc_log("vault-mk", "vault halts (no fallback entropy is generated, by design)");
    if (fail_hook) {
        fail_hook(why);           /* host tests: observe and longjmp away */
        /* a returning hook does NOT resume keygen - fall through to halt */
    }
    for (;;) {
#if defined(__aarch64__)
        __asm__ volatile ("wfe");
#else
        __asm__ volatile ("" ::: "memory");   /* host typecheck path (x86) */
#endif
    }
}

/* ---- health-test primitives (used by init/random, exercised by tests) ---- */

void oc_ent_health_reset(void) {
    memset(prev_raw, 0, sizeof prev_raw);
    memset(prev_ks, 0, sizeof prev_ks);
    memset(ks_carry, 0, sizeof ks_carry);
    have_prev_raw = 0;
    have_prev_ks = 0;
    ks_fill = 0;
    memset(apt_counts, 0, sizeof apt_counts);
    memset(apt_ring, 0, sizeof apt_ring);
    apt_head = 0;
    apt_fill = 0;
    stat_raw_blocks = 0;
    stat_apt_checks = 0;
    stat_ks_blocks = 0;
    oc_mb();
}

void oc_ent_set_fail_hook(void (*fn)(const char *why)) {
    fail_hook = fn;
    oc_mb();
}

/* run test: a full 32-byte block of one repeated byte = stuck noise source */
int oc_ent_health_run32(const uint8_t *blk) {
    for (uint32_t i = 1; i < OC_ENT_HEALTH_UNIT; i++) {
        if (blk[i] != blk[0]) return 0;
    }
    return -1;
}

/* repetition test: a new 32-byte block equal to the previous block */
int oc_ent_health_rep32(const uint8_t *blk) {
    stat_raw_blocks++;
    int rc = 0;
    if (have_prev_raw && memcmp(prev_raw, blk, OC_ENT_HEALTH_UNIT) == 0) rc = -1;
    memcpy(prev_raw, blk, OC_ENT_HEALTH_UNIT);
    have_prev_raw = 1;
    return rc;
}

/* adaptive proportion test: rolling 4096-byte window, fail when any byte
 * value reaches OC_ENT_APT_CUTOFF occurrences (SP 800-90B 4.4.2 shape with
 * alpha = 2^-20; cutoff computed exactly, see the file header). */
int oc_ent_health_apt32(const uint8_t *blk) {
    for (uint32_t i = 0; i < OC_ENT_HEALTH_UNIT; i++) {
        uint8_t b = blk[i];
        if (apt_fill < OC_ENT_APT_WINDOW) {
            apt_ring[apt_fill++] = b;
        } else {
            apt_counts[apt_ring[apt_head]]--;      /* evict oldest */
            apt_ring[apt_head] = b;
            apt_head = (apt_head + 1) % OC_ENT_APT_WINDOW;
        }
        apt_counts[b]++;
    }
    if (apt_fill < OC_ENT_APT_WINDOW) return 0;
    stat_apt_checks++;
    for (uint32_t v = 0; v < 256; v++) {
        if (apt_counts[v] >= OC_ENT_APT_CUTOFF) return -1;
    }
    return 0;
}

/* continuous DRBG output test: feed the keystream through a 32-byte block
 * comparator (handles request sizes not aligned to 32 via a carry buffer) */
int oc_ent_health_ks32(const uint8_t *ks, size_t n) {
    while (n--) {
        ks_carry[ks_fill++] = *ks++;
        if (ks_fill == OC_ENT_HEALTH_UNIT) {
            stat_ks_blocks++;
            int rc = 0;
            if (have_prev_ks && memcmp(prev_ks, ks_carry, OC_ENT_HEALTH_UNIT) == 0) rc = -1;
            memcpy(prev_ks, ks_carry, OC_ENT_HEALTH_UNIT);
            have_prev_ks = 1;
            ks_fill = 0;
            memset(ks_carry, 0, sizeof ks_carry);
            if (rc) return -1;
        }
    }
    return 0;
}

void oc_ent_health_stats(uint32_t *raw_blocks, uint32_t *apt_checks,
                         uint32_t *ks_blocks) {
    oc_mb();
    if (raw_blocks) *raw_blocks = stat_raw_blocks;
    if (apt_checks) *apt_checks = stat_apt_checks;
    if (ks_blocks)  *ks_blocks  = stat_ks_blocks;
}

/* ---- DRBG construction (ctx-parameterised so the KAT cannot touch the
 * runtime key; single shared scratch blocks, PD is single-hart) ---- */

static void rekey(oc_drbg_ctx_t *c, const char *domain, const uint8_t *fresh /* NULL = none */) {
    static uint8_t blk[88], out[32];
    uint64_t gi = ++c->gen_index;
    memcpy(blk, domain, 8);
    memcpy(blk + 8, c->key, 32);
    if (fresh) memcpy(blk + 40, fresh, 32);
    else       memset(blk + 40, 0, 32);
    for (int i = 0; i < 8; i++) blk[72 + i] = (uint8_t)(gi >> (8 * i));
    blk[80] = 0; blk[81] = 0; blk[82] = 0; blk[83] = 0;
    oc_sha256(out, blk, 84);
    memcpy(c->key, out, 32);
    memset(blk, 0, sizeof blk);
    memset(out, 0, sizeof out);
    oc_mb();
}

static void derive_nonce(const oc_drbg_ctx_t *c, uint8_t nonce[12]) {
    static uint8_t blk[56], out[32];
    memcpy(blk, "OcationN", 8);
    memcpy(blk + 8, c->key, 32);
    for (int i = 0; i < 8; i++) blk[40 + i] = (uint8_t)(c->gen_index >> (8 * i));
    blk[48] = 0; blk[49] = 0; blk[50] = 0; blk[51] = 0;
    oc_sha256(out, blk, 52);
    memcpy(nonce, out, 12);
    memset(blk, 0, sizeof blk);
    memset(out, 0, sizeof out);
    oc_mb();
}

/* ---- startup known-answer test ------------------------------------------
 * The construction chain (rekey -> derive_nonce -> ChaCha20 expand) run on
 * a FIXED test context must reproduce OC_ENT_KAT_EXPECTED byte for byte.
 * The embedded vector is generated by scripts/gen_kat.c from this exact
 * code (so it can never silently drift: tests/test_ent_health.c recomputes
 * it and compares against the constant). */
void oc_ent_kat_reference(uint8_t out[32]) {
    static const uint8_t kat_key0[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    };
    static const uint8_t kat_fresh[32] = {
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf,
        0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
        0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
    };
    oc_drbg_ctx_t c;
    uint8_t nonce[12];
    memset(&c, 0, sizeof c);
    memcpy(c.key, kat_key0, 32);
    c.gen_index = 0x1000;
    rekey(&c, "KATv1\0\0", kat_fresh);
    derive_nonce(&c, nonce);
    memset(out, 0, 32);
    occ_chacha20_xor(c.key, nonce, out, 32);
    memset(&c, 0, sizeof c);
    memset(nonce, 0, sizeof nonce);
}

/* OC_ENT_KAT_EXPECTED lives in mk_entropy.h (single source of truth shared
 * with the host test). */
static const uint8_t kat_expected[32] = OC_ENT_KAT_EXPECTED;

/* ---- pool plumbing (unchanged by hardening) ------------------------------ */

/* pop up to n bytes from the pool ring; returns bytes popped */
static uint32_t pool_pull(uint8_t *dst, uint32_t n) {
    uint32_t avail = pool->wptr - pool->rptr;
    uint32_t take = avail < n ? avail : n;
    uint32_t pos = pool->rptr % pool->size;
    oc_mb();
    if (pos + take <= pool->size) {
        memcpy(dst, (const uint8_t *)pool->data + pos, take);
    } else {
        uint32_t first = pool->size - pos;
        memcpy(dst, (const uint8_t *)pool->data + pos, first);
        memcpy(dst + first, (const uint8_t *)pool->data, take - first);
    }
    pool->rptr += take;
    return take;
}

/* wait until n bytes are available; re-kick the driver periodically.
 * 0 = ok, -1 = budget exhausted (caller fails closed). */
static int pool_wait(uint32_t n) {
    for (uint32_t i = 0; i < OC_RNG_SPIN_MAX; i++) {
        oc_mb();
        if ((pool->wptr - pool->rptr) >= n) return 0;
        if ((i & (OC_RNG_SPIN_NOTIFY - 1)) == 0) microkit_notify(MK_VLT_CH_RNG);
    }
    return -1;
}

int oc_ent_init(void) {
    pool = (oc_rng_pool_t *)(uintptr_t)oc_reg_rng;
    oc_mb();
    if (pool->magic != OC_RNG_POOL_MAGIC) {
        oc_log("vault-mk", "entropy: pool magic %x (expected %x) - rng_driver did not fill it",
               (unsigned)pool->magic, (unsigned)OC_RNG_POOL_MAGIC);
        return -1;
    }
    oc_ent_health_reset();

    /* startup health window: 4096 raw bytes through run+rep+APT BEFORE any
     * of them becomes key material (the first 32 double as the seed) */
    if (pool_wait(OC_ENT_APT_WINDOW) != 0) {
        oc_log("vault-mk", "entropy: pool starved at init (ready=%u, avail=%u)",
               (unsigned)pool->ready, (unsigned)(pool->wptr - pool->rptr));
        return -1;
    }
    static uint8_t win[OC_ENT_APT_WINDOW];
    bytes_from_pool += pool_pull(win, OC_ENT_APT_WINDOW);
    for (uint32_t i = 0; i < OC_ENT_APT_WINDOW / OC_ENT_HEALTH_UNIT; i++) {
        const uint8_t *blk = win + (size_t)i * OC_ENT_HEALTH_UNIT;
        if (oc_ent_health_run32(blk) != 0) {
            fail_closed("startup: stuck source (32 identical bytes in noise block)");
        }
        if (oc_ent_health_rep32(blk) != 0) {
            fail_closed("startup: repetition test failed (two identical noise blocks)");
        }
        if (oc_ent_health_apt32(blk) != 0) {
            fail_closed("startup: adaptive proportion test failed (byte value over cutoff)");
        }
    }

    /* construction KAT on the fixed test context (runtime key untouched) */
    uint8_t ref[32];
    oc_ent_kat_reference(ref);
    if (memcmp(ref, kat_expected, 32) != 0) {
        fail_closed("startup: KAT mismatch (DRBG construction deviates from the tested vector)");
    }
    memset(ref, 0, sizeof ref);

    /* seed from the health-tested stream */
    uint8_t seed[OC_ENT_HEALTH_UNIT];
    memcpy(seed, win, OC_ENT_HEALTH_UNIT);
    memset(win, 0, sizeof win);
    memset(&drbg, 0, sizeof drbg);     /* fresh runtime context at boot */
    rekey(&drbg, "SEEDv1\0\0", seed);
    memset(seed, 0, sizeof seed);
    inited = 1;
    return 0;
}

void oc_ent_random(uint8_t *buf, size_t n) {
    if (!inited) fail_closed("oc_ent_random before oc_ent_init");

    /* fold fresh entropy into the key on every call when available - but
     * only after the raw block passed the continuous noise tests */
    uint8_t fresh[OC_ENT_HEALTH_UNIT];
    int have_fresh = (pool_wait(OC_ENT_HEALTH_UNIT) == 0);
    if (have_fresh) {
        bytes_from_pool += pool_pull(fresh, OC_ENT_HEALTH_UNIT);
        if (oc_ent_health_run32(fresh) != 0) {
            fail_closed("continuous: stuck source (32 identical bytes in noise block)");
        }
        if (oc_ent_health_rep32(fresh) != 0) {
            fail_closed("continuous: repetition test failed (two identical noise blocks)");
        }
        if (oc_ent_health_apt32(fresh) != 0) {
            fail_closed("continuous: adaptive proportion test failed (byte value over cutoff)");
        }
        rekey(&drbg, "REKEYv1", fresh);
        bytes_since_entropy = 0;
    } else {
        noent_calls++;
        if (bytes_since_entropy + n > OC_RNG_NOENTROPY_LIMIT) {
            fail_closed("entropy starvation exceeded continuation budget");
        }
        rekey(&drbg, "REKEYv1", NULL);        /* capped deterministic continuation */
        bytes_since_entropy += (uint32_t)n;
    }
    memset(fresh, 0, sizeof fresh);

    uint8_t nonce[12];
    derive_nonce(&drbg, nonce);
    memset(buf, 0, n);
    occ_chacha20_xor(drbg.key, nonce, buf, n);   /* keystream XOR zeros */
    memset(nonce, 0, sizeof nonce);
    bytes_generated += (uint32_t)n;

    /* continuous DRBG output test: buf held zeros, so buf now IS the raw
     * keystream - feed it through the 32-byte block comparator */
    if (oc_ent_health_ks32(buf, n) != 0) {
        memset(buf, 0, n);                    /* do not release a bad block */
        fail_closed("continuous: DRBG output repetition test failed (keystream block repeat)");
    }
}

int oc_ent_probe_refill(void) {
    if (!inited) return -1;
    oc_mb();
    uint32_t seq0 = pool->seq;
    microkit_notify(MK_VLT_CH_RNG);              /* vault -> rng_driver */
    for (uint32_t i = 0; i < OC_RNG_SPIN_MAX; i++) {
        oc_mb();
        if (pool->seq != seq0) return 0;         /* driver -> vault loop closed */
    }
    return -1;
}

const char *oc_ent_source(void) {
    oc_mb();
    if (pool && pool->magic == OC_RNG_POOL_MAGIC && pool->ready) {
        return "virtio-rng(virtio-mmio bus.1, 16x4KB buffers)";
    }
    return "invalid";
}

void oc_ent_stats(uint32_t *from_pool, uint32_t *generated,
                  uint32_t *reseeds, uint32_t *noent) {
    *from_pool = bytes_from_pool;
    *generated = bytes_generated;
    *reseeds   = (uint32_t)drbg.gen_index;
    *noent     = noent_calls;
}
