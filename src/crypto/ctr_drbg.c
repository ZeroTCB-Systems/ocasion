/* ctr_drbg.c - SP 800-90A CTR_DRBG (AES-256). Simplified but functional. */
#include "ctr_drbg.h"
#include <string.h>

static void inc_counter(uint8_t *V) {
    for (int i = 15; i >= 0; i--) { if (++V[i]) break; }
}

static void block_encrypt(oc_ctr_drbg_t *d, const uint8_t *in, uint8_t *out) {
    oc_aes256_init(&d->aes, d->K);
    oc_aes256_encrypt_block(&d->aes, in, out);
}

/* CTR_DRBG_Update (with optional additional input) */
static void ctr_update(oc_ctr_drbg_t *d, const uint8_t *provided, size_t plen) {
    uint8_t temp[48]; /* 3 blocks */
    for (int i = 0; i < 3; i++) {
        inc_counter(d->V);
        block_encrypt(d, d->V, temp + i*16);
    }
    /* XOR provided data into temp (if any) */
    if (provided && plen) {
        size_t n = plen < 48 ? plen : 48;
        for (size_t i = 0; i < n; i++) temp[i] ^= provided[i];
    }
    memcpy(d->K, temp, 32);
    memcpy(d->V, temp + 32, 16);
}

void oc_ctr_drbg_init(oc_ctr_drbg_t *d, const uint8_t *entropy, size_t elen,
                      const uint8_t *nonce, size_t nlen,
                      const uint8_t *pers, size_t plen) {
    memset(d, 0, sizeof *d);
    /* seed = entropy || nonce || personalization, padded/truncated to 48 bytes */
    uint8_t seed[48];
    memset(seed, 0, 48);
    size_t off = 0;
    if (entropy && elen) { size_t n = elen < 48-off ? elen : 48-off; memcpy(seed+off, entropy, n); off += n; }
    if (nonce && nlen) { size_t n = nlen < 48-off ? nlen : 48-off; memcpy(seed+off, nonce, n); off += n; }
    if (pers && plen) { size_t n = plen < 48-off ? plen : 48-off; memcpy(seed+off, pers, n); off += n; }
    /* instantiate: K=0, V=0, then update */
    memset(d->K, 0, 32);
    memset(d->V, 0, 16);
    d->reseed_counter = 1;
    ctr_update(d, seed, 48);
}

void oc_ctr_drbg_reseed(oc_ctr_drbg_t *d, const uint8_t *entropy, size_t elen,
                        const uint8_t *add, size_t alen) {
    uint8_t seed[48];
    memset(seed, 0, 48);
    size_t off = 0;
    if (entropy && elen) { size_t n = elen < 48 ? elen : 48; memcpy(seed, entropy, n); off = n; }
    if (add && alen) { size_t n = alen < 48-off ? alen : 48-off; memcpy(seed+off, add, n); }
    ctr_update(d, seed, 48);
    d->reseed_counter = 1;
}

int oc_ctr_drbg_generate(oc_ctr_drbg_t *d, uint8_t *out, size_t n,
                         const uint8_t *add, size_t alen) {
    if (add && alen) {
        /* incorporate additional input */
        uint8_t tmp[48]; memset(tmp,0,48);
        size_t nn = alen < 48 ? alen : 48;
        memcpy(tmp, add, nn);
        ctr_update(d, tmp, 48);
    }
    size_t done = 0;
    while (done < n) {
        inc_counter(d->V);
        uint8_t blk[16];
        block_encrypt(d, d->V, blk);
        size_t take = (n - done) < 16 ? (n - done) : 16;
        memcpy(out + done, blk, take);
        done += take;
    }
    /* update after generate */
    ctr_update(d, NULL, 0);
    d->reseed_counter++;
    return 0;
}