/* aes256.h - minimal AES-256 block cipher (ECB single block) for CTR_DRBG.
 * Freestanding: no malloc, no libc beyond memcpy/memset. */
#ifndef OC_AES256_H
#define OC_AES256_H
#include <stdint.h>
#include <stddef.h>

#define OC_AES256_KEY_BYTES 32
#define OC_AES256_BLOCK_BYTES 16

typedef struct { uint8_t rk[15][16]; int nr; } oc_aes256_ctx_t;

void oc_aes256_init(oc_aes256_ctx_t *c, const uint8_t key[OC_AES256_KEY_BYTES]);
void oc_aes256_encrypt_block(const oc_aes256_ctx_t *c, const uint8_t in[16], uint8_t out[16]);

#endif