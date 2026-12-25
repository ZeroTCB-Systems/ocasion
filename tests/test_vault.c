/* test_vault.c - SHA-256/HMAC correctness (always) + full vault ops (liboqs) */
#include "common.h"
#include "ocasion.h"
#include "src/crypto/oc_crypto.h"
#include "src/crypto/sha256.h"
#include "src/core/log.h"
#include "src/pd/vault_ops.h"
#include <string.h>
#include <stdio.h>

int main(void) {
    /* ---- SHA-256 NIST vectors ---- */
    uint8_t d[32];
    char hex[120];
    oc_sha256(d, (const uint8_t *)"abc", 3);
    oc_hex1(hex, sizeof hex, d, 32);
    CHECK(strcmp(hex, "ba 78 16 bf 8f 01 cf ea 41 41 40 de 5d ae 22 23 "
                      "b0 03 61 a3 96 17 7a 9c b4 10 ff 61 f2 00 15 ad ") == 0);
    oc_sha256(d, (const uint8_t *)"", 0);
    oc_hex1(hex, sizeof hex, d, 32);
    CHECK(strcmp(hex, "e3 b0 c4 42 98 fc 1c 14 9a fb f4 c8 99 6f b9 24 "
                      "27 ae 41 e4 64 9b 93 4c a4 95 99 1b 78 52 b8 55 ") == 0);
    /* long input (> 1 block): one-shot == streaming */
    uint8_t big[200];
    memset(big, 'a', sizeof big);
    oc_sha256(d, big, sizeof big);
    oc_sha256_ctx c2;
    oc_sha256_init(&c2);
    oc_sha256_update(&c2, big, 96);
    oc_sha256_update(&c2, big + 96, sizeof big - 96);
    uint8_t d2[32];
    oc_sha256_final(&c2, d2);
    CHECK(memcmp(d, d2, 32) == 0);   /* streaming == one-shot */

    /* ---- HMAC internal consistency ---- */
    uint8_t key1[32], key2[32], mac1[32], mac2[32];
    memset(key1, 1, sizeof key1);
    memset(key2, 2, sizeof key2);
    occ_hmac_sha256(key1, 32, (const uint8_t *)"data", 4, mac1);
    occ_hmac_sha256(key1, 32, (const uint8_t *)"data", 4, mac2);
    CHECK(memcmp(mac1, mac2, 32) == 0);
    occ_hmac_sha256(key2, 32, (const uint8_t *)"data", 4, mac2);
    CHECK(memcmp(mac1, mac2, 32) != 0);
    occ_hmac_sha256(key1, 32, (const uint8_t *)"datb", 4, mac2);
    CHECK(memcmp(mac1, mac2, 32) != 0);

    /* ---- vault ops (liboqs backend) ---- */
    static oc_vault_state v;
    CHECK(oc_vault_init(&v) == 0);
    if (strcmp(oc_vault_backend(&v), "stub") == 0) {
        printf("test_vault: liboqs absent - public-key ops skipped (symmetric tests ran)\n");
        return TEST_RESULT("test_vault");
    }
    CHECK(v.have_kem && v.have_sig);

    uint32_t rf[OC_MAX_FIELDS], reqf[OC_MAX_FIELDS] = {0, 0, 0, 0};
    uint8_t out[OC_MAX_PAYLOAD], out2[OC_MAX_PAYLOAD];
    size_t olen;

    /* PK_GET: ML-DSA-44 public key, 1312 bytes */
    CHECK(oc_vault_op(&v, OC_OP_PK_GET, reqf, NULL, 0, rf, out, &olen) == 0);
    CHECK(olen == occ_sig_pk_len(&v.c));

    /* encaps -> ct + key0 */
    CHECK(oc_vault_op(&v, OC_OP_KEM_ENCAP, reqf, NULL, 0, rf, out, &olen) == 0);
    CHECK(olen == occ_kem_ct_len(&v.c));
    CHECK(rf[1] == 0);
    size_t ctlen = olen;

    /* decaps same ct -> key1 (independent derivation of same secret) */
    CHECK(oc_vault_op(&v, OC_OP_KEM_DECAPS, reqf, out, ctlen, rf, out2, &olen) == 0);
    CHECK(rf[1] == 1);

    /* seal under key0, open under key0 AND key1 */
    const char *secret = "ocasion-vault-secret";
    reqf[0] = 0;
    CHECK(oc_vault_op(&v, OC_OP_SEAL, reqf, (const uint8_t *)secret, strlen(secret), rf, out, &olen) == 0);
    size_t sealed = olen;
    reqf[0] = 0;
    CHECK(oc_vault_op(&v, OC_OP_OPEN, reqf, out, sealed, rf, out2, &olen) == 0);
    CHECK(olen == strlen(secret) && memcmp(out2, secret, olen) == 0);
    reqf[0] = 1;   /* key1 derives the same shared secret via KEM */
    CHECK(oc_vault_op(&v, OC_OP_OPEN, reqf, out, sealed, rf, out2, &olen) == 0);
    CHECK(memcmp(out2, secret, olen) == 0);

    /* tamper -> reject */
    out[12] ^= 1;
    reqf[0] = 0;
    CHECK(oc_vault_op(&v, OC_OP_OPEN, reqf, out, sealed, rf, out2, &olen) != 0);
    out[12] ^= 1;

    /* unknown key id -> NOKEY */
    reqf[0] = 15;
    CHECK(oc_vault_op(&v, OC_OP_OPEN, reqf, out, sealed, rf, out2, &olen) == -(int)OC_ERR_NOKEY);

    /* sign/verify ML-DSA-44 */
    const char *msg = "ocasion-signature-test";
    CHECK(oc_vault_op(&v, OC_OP_SIGN, reqf, (const uint8_t *)msg, strlen(msg), rf, out, &olen) == 0);
    CHECK(olen == occ_sig_len(&v.c));
    size_t siglen = olen;
    memcpy(out2, out, siglen);
    memcpy(out2 + siglen, msg, strlen(msg));
    CHECK(oc_vault_op(&v, OC_OP_VERIFY, reqf, out2, siglen + strlen(msg), rf, out, &olen) == 0);
    CHECK(rf[1] == 1);
    out2[0] ^= 1;
    CHECK(oc_vault_op(&v, OC_OP_VERIFY, reqf, out2, siglen + strlen(msg), rf, out, &olen) == 0);
    CHECK(rf[1] == 0);

    /* unknown op rejected */
    CHECK(oc_vault_op(&v, 99, reqf, NULL, 0, rf, out, &olen) == -(int)OC_ERR_BADARG);

    return TEST_RESULT("test_vault");
}
