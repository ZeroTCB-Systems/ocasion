/* oc_crypto_stub.c - no-public-key-crypto fallback backend.
 * Vault ops report OC_ERR_NOCRYPTO; tests skip when this backend is active.
 *
 * Microkit target (oc_TARGET_MICROKIT): backend name "sym" - public-key ops
 * still fail with OC_ERR_NOCRYPTO (ML-KEM/ML-DSA need a cross-compiled
 * liboqs; see port/microkit/PORT_NOTES.md) but the SYMMETRIC helpers are
 * real: HMAC-SHA256 (FIPS 198-1 over the FIPS 180-4 sha256.c) and a
 * deterministic-on-boot PRNG for nonces. This is what makes the SEAL/OPEN
 * roundtrip in the Microkit image genuine crypto.
 */
#include "oc_crypto.h"
#include <stdio.h>
#include <string.h>
#ifndef oc_TARGET_MICROKIT
#include <fcntl.h>
#include <unistd.h>
#endif
#include "sha256.h"     /* real HMAC needs SHA-256; sha256.c is built for
                           both host (LIBSRC) and target */
#include <stdint.h>

int occ_init(oc_crypto *c) {
    memset(c, 0, sizeof(*c));
#ifdef oc_TARGET_MICROKIT
    snprintf(c->backend, sizeof c->backend, "sym");
#else
    snprintf(c->backend, sizeof c->backend, "stub");
#endif
    return 0;                       /* init succeeds; per-op PK calls fail */
}

const char *occ_backend(const oc_crypto *c) { return c->backend; }

size_t occ_kem_pk_len(const oc_crypto *c)    { (void)c; return 1184; }
size_t occ_kem_ct_len(const oc_crypto *c)    { (void)c; return 1088; }
size_t occ_ss_len(const oc_crypto *c)        { (void)c; return 32; }
size_t occ_sig_pk_len(const oc_crypto *c)    { (void)c; return 32; }
size_t occ_sig_len(const oc_crypto *c)       { (void)c; return 64; }

int occ_kem_keygen (oc_crypto *c, uint8_t *pk, uint8_t *sk) { (void)c;(void)pk;(void)sk; return -1; }
int occ_kem_encaps (oc_crypto *c, const uint8_t *pk, uint8_t *ct, uint8_t *ss) { (void)c;(void)pk;(void)ct;(void)ss; return -1; }
int occ_kem_decaps (oc_crypto *c, const uint8_t *sk, const uint8_t *ct, uint8_t *ss) { (void)c;(void)sk;(void)ct;(void)ss; return -1; }
int occ_sign_keygen(oc_crypto *c, uint8_t *pk, uint8_t *sk) { (void)c;(void)pk;(void)sk; return -1; }
int occ_sign       (oc_crypto *c, const uint8_t *sk, const uint8_t *m, size_t n, uint8_t *sig) { (void)c;(void)sk;(void)m;(void)n;(void)sig; return -1; }
int occ_verify     (oc_crypto *c, const uint8_t *pk, const uint8_t *m, size_t n, const uint8_t *sig) { (void)c;(void)pk;(void)m;(void)n;(void)sig; return -1; }

/* occ_hmac_sha256 - REAL HMAC-SHA256 (RFC 2104 / FIPS 198-1) on BOTH backends
 * (host and Microkit). The old host-side stub fold (XOR of the key bytes into
 * one accumulator) was not key-sensitive for keys of even multiplicity -
 * test_vault caught it once the release verification ran the host suite with
 * the stub backend (the dev tree always built with liboqs and never hit it).
 * A MAC that is not a MAC must not ship under any backend name. */
void occ_hmac_sha256(const uint8_t *key, size_t klen,
                     const uint8_t *m, size_t n, uint8_t out[32]) {
    uint8_t k0[64], ipad[64], opad[64], ki[32];
    oc_sha256_ctx c;
    memset(k0, 0, sizeof k0);
    if (klen > 64) { oc_sha256(ki, key, klen); memcpy(k0, ki, 32); }
    else           { memcpy(k0, key, klen); }
    for (int i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k0[i] ^ 0x36);
        opad[i] = (uint8_t)(k0[i] ^ 0x5c);
    }
    oc_sha256_init(&c);
    oc_sha256_update(&c, ipad, 64);
    oc_sha256_update(&c, m, n);
    uint8_t inner[32];
    oc_sha256_final(&c, inner);
    oc_sha256_init(&c);
    oc_sha256_update(&c, opad, 64);
    oc_sha256_update(&c, inner, 32);
    oc_sha256_final(&c, out);
}

#ifdef oc_TARGET_MICROKIT
void occ_random(uint8_t *buf, size_t n) {
    /* no /dev/urandom on Microkit: xorshift64* seeded from the ARM generic
     * counter at first use. Deterministic per boot - fine for demo nonces,
     * NOT for production key generation (needs a real DRBG + entropy source).
     * On target this branch is DEAD CODE since the entropy plane: the vault
     * (the only oc_vault_op caller, hence the only randombytes consumer)
     * links the liboqs backend, whose occ_random forwards to the virtio-rng
     * DRBG - see port/microkit/ENTROPY_PORT.md. No fallback was added here
     * on purpose: if this branch ever becomes reachable, the ledger should
     * say so, not hide it. */
    static uint64_t s;
    if (!s) {
        uint64_t cnt;
        __asm__ volatile ("mrs %0, cntpct_el0" : "=r"(cnt));
        s = cnt ^ 0x9E3779B97F4A7C15ULL;
        if (!s) s = 0xA5A5A5A5A5A5A5A5ULL;
    }
    for (size_t i = 0; i < n; i++) {
        s ^= s >> 12; s ^= s << 25; s ^= s >> 27;
        buf[i] = (uint8_t)((s * 0x2545F4914F6CDD1DULL) >> 56);
    }
}
#else

void occ_random(uint8_t *buf, size_t n) {
    static int fd = -1;
    if (fd < 0) fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    size_t got = 0;
    while (fd >= 0 && got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    if (got < n) for (size_t i = got; i < n; i++) buf[i] = (uint8_t)(i * 131 + 7);
}
#endif
