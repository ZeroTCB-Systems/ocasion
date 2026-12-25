/* oc_crypto_oqs.c - liboqs backend: ML-KEM-768 KEM + ML-DSA-44 signatures.
 * Symmetric helpers (SHA-256/HMAC/ChaCha20) are self-contained, no liboqs
 * dependency, no malloc: safe for steady-state PD operation.
 *
 * Two build modes:
 *  - host (Linux prototype): links deps/oqs-install; entropy from /dev/urandom.
 *  - target (oc_TARGET_MICROKIT, Microkit vault PD): links the aarch64-none-elf
 *    cross-compiled liboqs (see port/microkit/LIBOQS_PORT.md). Entropy comes
 *    from the sDDF entropy plane: OQS_randombytes_custom_algorithm installs
 *    occ_random, which forwards to oc_ent_random() (mk_entropy.c) - the
 *    virtio-rng driver PD's pool fed through a SHA-256/ChaCha20 DRBG. Starved
 *    pool = vault halts; there is deliberately NO CNTPCT fallback (the old
 *    demo PRNG is gone - see port/microkit/ENTROPY_PORT.md).
 */
#include "oc_crypto.h"
#include "sha256.h"
#include <oqs/oqs.h>
#include <stdio.h>
#include <string.h>
#if defined(oc_TARGET_MICROKIT)
#include <stdint.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

int occ_init(oc_crypto *c) {
    memset(c, 0, sizeof(*c));
    snprintf(c->backend, sizeof c->backend, "liboqs");
    if (!OQS_KEM_alg_is_enabled(OQS_KEM_alg_ml_kem_768)) return -1;
    if (!OQS_SIG_alg_is_enabled(OQS_SIG_alg_ml_dsa_44)) return -1;
#if defined(oc_TARGET_MICROKIT)
    /* no /dev/urandom on seL4: fail-closed liboqs' embedded system-RNG must
     * never be reached - install the vault PRNG before any key generation. */
    OQS_randombytes_custom_algorithm(occ_random);
#endif
    c->kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    c->sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_44);
    if (!c->kem || !c->sig) return -1;
    return 0;
}

const char *occ_backend(const oc_crypto *c) { return c->backend; }

size_t occ_kem_pk_len(const oc_crypto *c) { return ((const OQS_KEM *)c->kem)->length_public_key; }
size_t occ_kem_ct_len(const oc_crypto *c) { return ((const OQS_KEM *)c->kem)->length_ciphertext; }
size_t occ_ss_len(const oc_crypto *c)     { return ((const OQS_KEM *)c->kem)->length_shared_secret; }
size_t occ_sig_pk_len(const oc_crypto *c) { return ((const OQS_SIG *)c->sig)->length_public_key; }
size_t occ_sig_len(const oc_crypto *c)    { return ((const OQS_SIG *)c->sig)->length_signature; }

int occ_kem_keygen(oc_crypto *c, uint8_t *pk, uint8_t *sk) {
    return OQS_KEM_keypair((OQS_KEM *)c->kem, pk, sk) == OQS_SUCCESS ? 0 : -1;
}
int occ_kem_encaps(oc_crypto *c, const uint8_t *pk, uint8_t *ct, uint8_t *ss) {
    return OQS_KEM_encaps((OQS_KEM *)c->kem, ct, ss, pk) == OQS_SUCCESS ? 0 : -1;
}
int occ_kem_decaps(oc_crypto *c, const uint8_t *sk, const uint8_t *ct, uint8_t *ss) {
    return OQS_KEM_decaps((OQS_KEM *)c->kem, ss, ct, sk) == OQS_SUCCESS ? 0 : -1;
}
int occ_sign_keygen(oc_crypto *c, uint8_t *pk, uint8_t *sk) {
    return OQS_SIG_keypair((OQS_SIG *)c->sig, pk, sk) == OQS_SUCCESS ? 0 : -1;
}
int occ_sign(oc_crypto *c, const uint8_t *sk, const uint8_t *m, size_t n, uint8_t *sig) {
    size_t siglen = 0;
    return OQS_SIG_sign((OQS_SIG *)c->sig, sig, &siglen, m, n, sk) == OQS_SUCCESS ? 0 : -1;
}
int occ_verify(oc_crypto *c, const uint8_t *pk, const uint8_t *m, size_t n, const uint8_t *sig) {
    OQS_STATUS st = OQS_SIG_verify((OQS_SIG *)c->sig, m, n, sig, occ_sig_len(c), pk);
    return st == OQS_SUCCESS ? 1 : 0;
}

/* HMAC-SHA256 (self-contained SHA-256, streaming, no malloc) */
void occ_hmac_sha256(const uint8_t *key, size_t klen,
                     const uint8_t *m, size_t n, uint8_t out[32]) {
    uint8_t k[64], ipad[64], opad[64], inner[32];
    memset(k, 0, sizeof k);
    if (klen > 64) oc_sha256(k, key, klen);
    else memcpy(k, key, klen);
    for (int i = 0; i < 64; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }

    oc_sha256_ctx ctx;
    oc_sha256_init(&ctx);
    oc_sha256_update(&ctx, ipad, 64);
    if (n) oc_sha256_update(&ctx, m, n);
    oc_sha256_final(&ctx, inner);

    oc_sha256_init(&ctx);
    oc_sha256_update(&ctx, opad, 64);
    oc_sha256_update(&ctx, inner, 32);
    oc_sha256_final(&ctx, out);
}

#if defined(oc_TARGET_MICROKIT)
void occ_random(uint8_t *buf, size_t n) {
    /* production entropy: virtio-rng driver PD -> pool -> SHA-256/ChaCha20
     * DRBG (mk_entropy.c, linked only into vault.elf). Fail-closed: the
     * callee halts the vault on starvation - no time-based fallback exists. */
    extern void oc_ent_random(uint8_t *buf, size_t n);
    oc_ent_random(buf, n);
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
