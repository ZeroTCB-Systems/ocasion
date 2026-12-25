/* sha256.h - self-contained SHA-256 (FIPS 180-4), used for HMAC in the vault */
#ifndef OC_SHA256_H
#define OC_SHA256_H

#include <stdint.h>
#include <stddef.h>

void oc_sha256(uint8_t out[32], const uint8_t *m, size_t n);

/* streaming form for HMAC (no malloc) */
typedef struct {
    uint32_t h[8];
    uint64_t nbytes;
    uint8_t  buf[64];
    size_t   buflen;
} oc_sha256_ctx;

void oc_sha256_init(oc_sha256_ctx *c);
void oc_sha256_update(oc_sha256_ctx *c, const uint8_t *m, size_t n);
void oc_sha256_final(oc_sha256_ctx *c, uint8_t out[32]);

#endif /* OC_SHA256_H */
