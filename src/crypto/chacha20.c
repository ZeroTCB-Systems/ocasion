/*
 * chacha20.c - minimal, self-contained ChaCha20 (RFC 8439) keystream XOR.
 * Used by the vault PD to seal data under ML-KEM shared secrets.
 */
#include <stdint.h>
#include <string.h>

static inline uint32_t rotl(uint32_t v, unsigned c) { return (v << c) | (v >> (32 - c)); }

#define QR(a,b,c,d) do {                       \
    a += b; d ^= a; d = rotl(d, 16);           \
    c += d; b ^= c; b = rotl(b, 12);           \
    a += b; d ^= a; d = rotl(d, 8);            \
    c += d; b ^= c; b = rotl(b, 7);            \
} while (0)

static void chacha_block(const uint32_t in[16], uint8_t out[64]) {
    uint32_t x[16];
    memcpy(x, in, 64);
    for (int i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8],  x[12]);
        QR(x[1], x[5], x[9],  x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8],  x[13]);
        QR(x[3], x[4], x[9],  x[14]);
    }
    for (int i = 0; i < 16; i++) {
        uint32_t v = x[i] + in[i];
        out[4 * i + 0] = (uint8_t)(v);
        out[4 * i + 1] = (uint8_t)(v >> 8);
        out[4 * i + 2] = (uint8_t)(v >> 16);
        out[4 * i + 3] = (uint8_t)(v >> 24);
    }
}

void occ_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                      uint8_t *buf, size_t n) {
    static const char sigma[] = "expand 32-byte k";
    uint32_t st[16];
    st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574;
    for (int i = 0; i < 8; i++)
        st[4 + i] = (uint32_t)key[4 * i] | ((uint32_t)key[4 * i + 1] << 8)
                  | ((uint32_t)key[4 * i + 2] << 16) | ((uint32_t)key[4 * i + 3] << 24);
    st[12] = 1;   /* counter starts at 1 per RFC 8439 */
    for (int i = 0; i < 3; i++)
        st[13 + i] = (uint32_t)nonce[4 * i] | ((uint32_t)nonce[4 * i + 1] << 8)
                   | ((uint32_t)nonce[4 * i + 2] << 16) | ((uint32_t)nonce[4 * i + 3] << 24);
    (void)sigma;

    size_t off = 0;
    while (off < n) {
        uint8_t ks[64];
        chacha_block(st, ks);
        st[12]++;
        size_t k = n - off > 64 ? 64 : n - off;
        for (size_t i = 0; i < k; i++) buf[off + i] ^= ks[i];
        off += k;
    }
}
