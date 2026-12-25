/*
 * vault_ops.h - key-isolated crypto operations for the vault PD.
 *
 * All state lives in the caller-provided struct (fixed size, no malloc).
 * Shared secrets derived from ML-KEM encapsulation NEVER leave the struct:
 * SEAL/OPEN run inside the vault; only ct/pk/sig cross IPC.
 */
#ifndef OC_VAULT_OPS_H
#define OC_VAULT_OPS_H

#include "ocasion.h"
#include "../crypto/oc_crypto.h"

#define OC_VAULT_MAX_KEYS 16
#define OC_VAULT_SEAL_MAX 4000   /* plaintext cap: 12 nonce + ct + 32 tag <= 4048 */

typedef struct oc_vault_state {
    oc_crypto c;
    int have_kem, have_sig;
    uint8_t kem_pk[4096], kem_sk[8192];    /* ML-KEM-768: pk 1184, sk 2400 */
    uint8_t sig_pk[2048], sig_sk[4096];    /* ML-DSA-44:  pk 1312, sk 2560 */
    struct { int used; uint8_t ss[32]; } keys[OC_VAULT_MAX_KEYS];
    uint64_t ops, rejects;
} oc_vault_state;

/* 0 on success (backend still may be "stub": per-op failures possible) */
int         oc_vault_init(oc_vault_state *v);
const char *oc_vault_backend(oc_vault_state *v);

/* Unified op handler. req_fields: f0=key_id etc. On return rsp_fields[]
 * carries op-specific metadata (f0=status for non-crypto errors handled by
 * caller; f1=key_id / validity). out must be >= OC_MAX_PAYLOAD bytes.
 * Returns 0 ok, or -(OC_ERR_*) on failure. */
int oc_vault_op(oc_vault_state *v, uint32_t op,
                const uint32_t req_fields[OC_MAX_FIELDS],
                const uint8_t *in, size_t inlen,
                uint32_t rsp_fields[OC_MAX_FIELDS],
                uint8_t *out, size_t *outlen);

#endif /* OC_VAULT_OPS_H */
