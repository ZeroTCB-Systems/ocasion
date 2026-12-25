/*
 * oc_crypto.h - pluggable crypto backend for the vault PD.
 *
 * Backend "liboqs": ML-KEM-768 KEM + ML-DSA-44 signatures (liboqs static lib).
 * Backend "stub":   no public-key crypto; vault ops fail with OC_ERR_NOCRYPTO.
 *
 * Key isolation contract enforced by the vault PD:
 *   - KEM shared secrets NEVER leave the vault process (SEAL/OPEN run inside)
 *   - only public keys and signatures cross the IPC boundary
 */
#ifndef OC_CRYPTO_H
#define OC_CRYPTO_H

#include <stdint.h>
#include <stddef.h>

typedef struct oc_crypto {
    void   *kem;        /* OQS_KEM* (ml_kem_768) in liboqs backend */
    void   *sig;        /* OQS_SIG* (ml_dsa_44) in liboqs backend */
    char    backend[16];
} oc_crypto;

/* 0 ok; -1 = backend unavailable entirely */
int  occ_init(oc_crypto *c);
const char *occ_backend(const oc_crypto *c);

size_t occ_kem_pk_len(const oc_crypto *c);    /* ML-KEM-768: 1184 */
size_t occ_kem_ct_len(const oc_crypto *c);    /*             1088 */
size_t occ_ss_len(const oc_crypto *c);        /*               32 */
size_t occ_sig_pk_len(const oc_crypto *c);    /* ML-DSA-44 pk: 1312 */
size_t occ_sig_len(const oc_crypto *c);       /*             2420 */

int occ_kem_keygen (oc_crypto *c, uint8_t *pk, uint8_t *sk);
int occ_kem_encaps (oc_crypto *c, const uint8_t *pk, uint8_t *ct, uint8_t *ss);
int occ_kem_decaps (oc_crypto *c, const uint8_t *sk, const uint8_t *ct, uint8_t *ss);
int occ_sign_keygen(oc_crypto *c, uint8_t *pk, uint8_t *sk);
int occ_sign       (oc_crypto *c, const uint8_t *sk, const uint8_t *m, size_t n, uint8_t *sig);
/* returns 1 valid, 0 invalid, -1 error */
int occ_verify     (oc_crypto *c, const uint8_t *pk, const uint8_t *m, size_t n, const uint8_t *sig);

/* symmetric helpers (available in both backends) */
void occ_hmac_sha256(const uint8_t *key, size_t klen,
                     const uint8_t *m, size_t n, uint8_t out[32]);
void occ_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                      uint8_t *buf, size_t n);            /* in place */
void occ_random(uint8_t *buf, size_t n);

#endif /* OC_CRYPTO_H */
