/* ctr_drbg.h - SP 800-90A CTR_DRBG (AES-256) - optional validated-style
 * construction. Freestanding: no malloc. */
#ifndef OC_CTR_DRBG_H
#define OC_CTR_DRBG_H
#include <stdint.h>
#include <stddef.h>
#include "aes256.h"

#define OC_CTR_DRBG_KEY_BYTES 32
#define OC_CTR_DRBG_BLOCK 16

typedef struct {
    oc_aes256_ctx_t aes;
    uint8_t K[OC_CTR_DRBG_KEY_BYTES];
    uint8_t V[OC_CTR_DRBG_BLOCK];
    uint64_t reseed_counter;
} oc_ctr_drbg_t;

void oc_ctr_drbg_init(oc_ctr_drbg_t *d, const uint8_t *entropy, size_t elen,
                      const uint8_t *nonce, size_t nlen,
                      const uint8_t *pers, size_t plen);
int  oc_ctr_drbg_generate(oc_ctr_drbg_t *d, uint8_t *out, size_t n,
                          const uint8_t *add, size_t alen);
void oc_ctr_drbg_reseed(oc_ctr_drbg_t *d, const uint8_t *entropy, size_t elen,
                        const uint8_t *add, size_t alen);

#endif