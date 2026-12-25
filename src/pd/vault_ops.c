/* vault_ops.c - the actual vault logic (single translation unit, testable) */
#include "vault_ops.h"
#include "../core/fault.h"
#include <string.h>
#include <stdio.h>

int oc_vault_init(oc_vault_state *v) {
    memset(v, 0, sizeof(*v));
    if (occ_init(&v->c) != 0) return -1;
    if (strcmp(occ_backend(&v->c), "liboqs") == 0) {
        v->have_kem = occ_kem_keygen(&v->c, v->kem_pk, v->kem_sk) == 0;
        v->have_sig = occ_sign_keygen(&v->c, v->sig_pk, v->sig_sk) == 0;
        if (!v->have_kem || !v->have_sig) return -1;
    }
#if defined(oc_TARGET_MICROKIT)
    /* symmetric-only target backend ("sym"): provision one demo key slot so
     * the SEAL/OPEN path is exercisable on target. The demo secret is
     * generated INSIDE the vault PD and never crosses IPC. Production builds
     * need ML-KEM encapsulated secrets (cross-compiled liboqs). */
    if (strcmp(occ_backend(&v->c), "liboqs") != 0) {
        occ_random(v->keys[0].ss, 32);
        v->keys[0].used = 1;
    }
#endif
    return 0;
}

const char *oc_vault_backend(oc_vault_state *v) { return occ_backend(&v->c); }

/* derive per-purpose subkeys from a shared secret */
static void vault_subkey(const uint8_t ss[32], const char *label, uint8_t out[32]) {
    occ_hmac_sha256(ss, 32, (const uint8_t *)label, strlen(label), out);
}

int oc_vault_op(oc_vault_state *v, uint32_t op,
                const uint32_t req_fields[OC_MAX_FIELDS],
                const uint8_t *in, size_t inlen,
                uint32_t rsp_fields[OC_MAX_FIELDS],
                uint8_t *out, size_t *outlen) {
    v->ops++;
    rsp_fields[0] = OC_OK; rsp_fields[1] = 0; rsp_fields[2] = 0; rsp_fields[3] = 0;
    *outlen = 0;

    if (oc_fault("vault_busy")) return -OC_ERR_BUSY;

    switch ((oc_op)op) {
    case OC_OP_PK_GET:
        if (!v->have_sig) return -OC_ERR_NOCRYPTO;
        *outlen = occ_sig_pk_len(&v->c);
        memcpy(out, v->sig_pk, *outlen);
        return 0;

    case OC_OP_KEM_ENCAP: {
        if (!v->have_kem) return -OC_ERR_NOCRYPTO;
        int free_idx = -1;
        for (int i = 0; i < OC_VAULT_MAX_KEYS; i++)
            if (!v->keys[i].used) { free_idx = i; break; }
        if (free_idx < 0) return -OC_ERR_NOROOM;
        uint8_t *ct = out;
        *outlen = occ_kem_ct_len(&v->c);
        if (occ_kem_encaps(&v->c, v->kem_pk, ct, v->keys[free_idx].ss)) return -OC_ERR_GENERIC;
        v->keys[free_idx].used = 1;
        rsp_fields[1] = (uint32_t)free_idx;   /* key id */
        return 0;
    }

    case OC_OP_KEM_DECAPS: {
        if (!v->have_kem) return -OC_ERR_NOCRYPTO;
        if (inlen != occ_kem_ct_len(&v->c)) return -OC_ERR_BADARG;
        int free_idx = -1;
        for (int i = 0; i < OC_VAULT_MAX_KEYS; i++)
            if (!v->keys[i].used) { free_idx = i; break; }
        if (free_idx < 0) return -OC_ERR_NOROOM;
        if (occ_kem_decaps(&v->c, v->kem_sk, in, v->keys[free_idx].ss)) return -OC_ERR_GENERIC;
        v->keys[free_idx].used = 1;
        rsp_fields[1] = (uint32_t)free_idx;
        return 0;
    }

    case OC_OP_SEAL: {
        uint32_t kid = req_fields[0];
        if (kid >= OC_VAULT_MAX_KEYS || !v->keys[kid].used) return -OC_ERR_NOKEY;
        if (inlen == 0 || inlen > OC_VAULT_SEAL_MAX) return -OC_ERR_NOROOM;
        uint8_t kenc[32], kmac[32];
        vault_subkey(v->keys[kid].ss, "ocasion-seal-enc", kenc);
        vault_subkey(v->keys[kid].ss, "ocasion-seal-mac", kmac);
        uint8_t nonce[12];
        occ_random(nonce, sizeof nonce);
        memcpy(out, nonce, 12);          /* nonce prefixes the sealed blob */
        uint8_t *body = out + 12;
        memcpy(body, in, inlen);
        occ_chacha20_xor(kenc, nonce, body, inlen);
        uint8_t tag[32];
        occ_hmac_sha256(kmac, 32, out, 12 + inlen, tag);   /* tag over nonce||ct */
        memcpy(out + 12 + inlen, tag, 32);
        *outlen = 12 + inlen + 32;
        rsp_fields[1] = kid;
        return 0;
    }

    case OC_OP_OPEN: {
        uint32_t kid = req_fields[0];
        if (kid >= OC_VAULT_MAX_KEYS || !v->keys[kid].used) return -OC_ERR_NOKEY;
        if (inlen < 12 + 1 + 32) return -OC_ERR_BADARG;
        size_t ctlen = inlen - 12 - 32;
        uint8_t kenc[32], kmac[32], tag[32];
        vault_subkey(v->keys[kid].ss, "ocasion-seal-enc", kenc);
        vault_subkey(v->keys[kid].ss, "ocasion-seal-mac", kmac);
        occ_hmac_sha256(kmac, 32, in, 12 + ctlen, tag);
        if (memcmp(tag, in + 12 + ctlen, 32) != 0) { v->rejects++; return -OC_ERR_GENERIC; }
        memcpy(out, in + 12, ctlen);
        occ_chacha20_xor(kenc, in, out, ctlen);
        *outlen = ctlen;
        rsp_fields[1] = kid;
        return 0;
    }

    case OC_OP_SIGN: {
        if (!v->have_sig) return -OC_ERR_NOCRYPTO;
        if (inlen == 0) return -OC_ERR_BADARG;
        *outlen = occ_sig_len(&v->c);
        return occ_sign(&v->c, v->sig_sk, in, inlen, out) ? -OC_ERR_GENERIC : 0;
    }

    case OC_OP_VERIFY: {
        if (!v->have_sig) return -OC_ERR_NOCRYPTO;
        size_t siglen = occ_sig_len(&v->c);
        if (inlen <= siglen) return -OC_ERR_BADARG;
        int r = occ_verify(&v->c, v->sig_pk, in + siglen, inlen - siglen, in);
        rsp_fields[1] = (r == 1) ? 1u : 0u;    /* validity */
        return (r < 0) ? -OC_ERR_GENERIC : 0;
    }

    default:
        v->rejects++;
        return -OC_ERR_BADARG;
    }
}
