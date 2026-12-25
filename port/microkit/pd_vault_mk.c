/*
 * pd_vault_mk.c - Microkit port: vault PD.
 *
 * Key isolation contract (same as the Linux prototype): shared secrets and
 * key slots never leave this PD's address space; only ciphertext, public
 * keys and signatures cross the IPC boundary.
 *
 * On Microkit the vault is a synchronous PPC server: the broker ppcalls the
 * vault on channel 0 (vault-side id), the request rides message registers
 * (op + fields + len) and the payload rides the shared region's staging
 * buffer (4KB-class payloads don't fit in message registers). The reply
 * rides the same stage; MRs carry status.
 *
 * ENTROPY plane (hardware plane, like netin's eth_driver channels): the
 * vault has exactly ONE extra channel (id 1) to the rng_driver PD plus the
 * read-only window over the shared entropy pool. Key generation randomness
 * comes from virtio-rng through the fail-closed DRBG in mk_entropy.c - if
 * the pool is invalid or starved beyond its budget, the vault HALTS before
 * any key material exists. No CNTPCT fallback anywhere.
 */
#include "mk_common.h"
#include "mk_entropy.h"
#include "ocasion.h"
#include "src/core/log.h"
#include "src/core/fault.h"
#include "src/pd/vault_ops.h"
#include <string.h>

uint64_t oc_reg_broker;      /* patched by the microkit tool (setvar_vaddr) */

static oc_vault_state vault;
static mk_region *reg;

static uint64_t ops, errs;
static uint32_t rng_notifies;

/* entropy fail-closed at boot: halt BEFORE becoming a ppcall server, so a
 * broken entropy plane can never produce key material (or hang the broker
 * mid-op - the vault never starts serving) */
static void entropy_fail_closed(const char *why) {
    oc_log("vault-mk", "ENTROPY FAIL-CLOSED: %s", why);
    oc_log("vault-mk", "vault halts before serving any op (no fallback entropy, by design)");
    for (;;) {
#if defined(__aarch64__)
        __asm__ volatile ("wfe");   /* sleep until an event; seL4 handles it */
#else
        __asm__ volatile ("" ::: "memory");   /* host typecheck path (x86) */
#endif
    }
}

/*
 * Boot-time selftest: exercise the cross-compiled liboqs ML-KEM-768 and
 * ML-DSA-44 paths inside the vault PD's own address space. Shared secrets
 * generated here never cross IPC (they stay in PD-local statics), matching
 * the vault's key-isolation contract. Buffers are static -> bss, not stack:
 * ML-DSA-44 keypair/sign already make heavy use of the 128KB PD stack.
 */
static void vault_selftest(const oc_vault_state *v) {
    if (!v->have_kem || !v->have_sig) return;   /* non-PK backend: skip */

    static uint8_t ct[2048], ss1[64], ss2[64];
    static uint8_t msg[64], sig[4096], msg2[64];
    int kem_ok = 0, sig_ok = 0;

    do {
        size_t ctlen = occ_kem_ct_len(&v->c);
        size_t sslen = occ_ss_len(&v->c);
        if (ctlen > sizeof ct || sslen > sizeof ss1) break;
        if (occ_kem_encaps(&v->c, v->kem_pk, ct, ss1)) break;
        if (occ_kem_decaps(&v->c, v->kem_sk, ct, ss2)) break;
        kem_ok = (memcmp(ss1, ss2, sslen) == 0);
    } while (0);

    do {
        size_t siglen = occ_sig_len(&v->c);
        if (siglen > sizeof sig) break;
        for (size_t i = 0; i < sizeof msg; i++) msg[i] = (uint8_t)(i * 7u + 1u);
        if (occ_sign(&v->c, v->sig_sk, msg, sizeof msg, sig)) break;
        if (occ_verify(&v->c, v->sig_pk, msg, sizeof msg, sig) != 1) break;
        memcpy(msg2, msg, sizeof msg);
        msg2[0] ^= 1u;
        if (occ_verify(&v->c, v->sig_pk, msg2, sizeof msg2, sig) != 0) break;
        sig_ok = 1;
    } while (0);

    oc_log("vault-mk", "oqs selftest: ML-KEM-768 enc/dec %s, ML-DSA-44 sign/verify %s",
           kem_ok ? "PASS" : "FAIL", sig_ok ? "PASS" : "FAIL");
    oc_log("vault-mk", "oqs heap pool: high-water %u B of %u B (one-shot struct allocs)",
           (unsigned)mk_heap_used_max(), (unsigned)mk_heap_size());
}

void init(void) {
    oc_fault_configure(NULL);
    reg = mk_region_of(oc_reg_broker);
    oc_ring_init(&reg->up);   /* up ring before first use (see pd_dataplane_mk.c) */

    /* entropy plane FIRST: oc_ent_init fails closed (halts) if the pool is
     * invalid or starved; on success every later OQS keygen/sign draw goes
     * through the virtio-rng-fed DRBG (mk_entropy.c -> occ_random). */
    if (oc_ent_init() != 0) entropy_fail_closed("entropy pool invalid or starved");
    {
        uint32_t fp, gen, rs, ne;
        oc_ent_stats(&fp, &gen, &rs, &ne);
        oc_log("vault-mk", "entropy: source=%s, drawn=%u B (key changes=%u, noent=%u)",
               oc_ent_source(), (unsigned)fp, (unsigned)rs, (unsigned)ne);
        uint32_t rb, ac, kb;
        oc_ent_health_stats(&rb, &ac, &kb);
        oc_log("vault-mk", "entropy health: startup OK (KAT match, %u raw blocks, APT window %u B cutoff %u)",
               rb, (unsigned)OC_ENT_APT_WINDOW, (unsigned)OC_ENT_APT_CUTOFF);
    }

    memset(&vault, 0, sizeof vault);
    (void)oc_vault_init(&vault);        /* PK ops live here (real ML-KEM-768 keygen) */
    oc_log("vault-mk", "booted: backend=%s (keys never leave this PD)",
           oc_vault_backend(&vault));
    vault_selftest(&vault);

    /* refill roundtrip probe: vault -> rng_driver notify -> device topup ->
     * vault notify, observed as a pool seq bump. Proves the entropy channel
     * and the driver's service loop work on target, not just the boot fill. */
    if (oc_ent_probe_refill() == 0) {
        uint32_t fp, gen, rs, ne;
        oc_ent_stats(&fp, &gen, &rs, &ne);
        oc_log("vault-mk", "entropy refill roundtrip: OK (key changes=%u, drawn=%u B)",
               (unsigned)rs, (unsigned)fp);
        oc_log("vault-mk", "entropy health: continuous armed (rep 32B, run 32B, APT %uB, ks 32B)",
               (unsigned)OC_ENT_APT_WINDOW);
    } else {
        oc_log("vault-mk", "entropy refill roundtrip: FAILED (driver not servicing)");
        entropy_fail_closed("refill roundtrip failed");
    }
}

microkit_msginfo protected(microkit_channel ch, microkit_msginfo info) {
    seL4_Word label = microkit_msginfo_get_label(info);

    /* the vault's single channel is id 0; anything else is a tool bug */
    if (ch != MK_CH_BROKER) {
        errs++;
        microkit_mr_set(MK_MR_STATUS, MK_ST_BAD);
        microkit_mr_set(MK_MR_DETAIL, (uint32_t)OC_ERR_GENERIC);
        microkit_mr_set(MK_MR_RLEN, 0);
        microkit_mr_set(MK_MR_AUX, 0);
        return microkit_msginfo_new(label, MK_MRS_RSP);
    }

    if (label != MK_LBL_VAULT_OP) {
        errs++;
        microkit_mr_set(MK_MR_STATUS, MK_ST_BAD);
        microkit_mr_set(MK_MR_DETAIL, (uint32_t)OC_ERR_BADARG);
        microkit_mr_set(MK_MR_RLEN, 0);
        microkit_mr_set(MK_MR_AUX, 0);
        return microkit_msginfo_new(label, MK_MRS_RSP);
    }

    static uint8_t inb[OC_MAX_PAYLOAD], outb[OC_MAX_PAYLOAD];
    uint32_t op = (uint32_t)microkit_mr_get(MK_MR_OP);
    uint32_t req_fields[OC_MAX_FIELDS] = {
        (uint32_t)microkit_mr_get(MK_MR_F0),
        (uint32_t)microkit_mr_get(MK_MR_F1),
        (uint32_t)microkit_mr_get(MK_MR_F2),
        (uint32_t)microkit_mr_get(MK_MR_F3),
    };
    uint32_t rsp_fields[OC_MAX_FIELDS] = {0, 0, 0, 0};
    uint32_t len = (uint32_t)microkit_mr_get(MK_MR_LEN);

    if (len > OC_MAX_PAYLOAD) {
        microkit_mr_set(MK_MR_STATUS, MK_ST_ERR);
        microkit_mr_set(MK_MR_DETAIL, (uint32_t)OC_ERR_BADARG);
        microkit_mr_set(MK_MR_RLEN, 0);
        microkit_mr_set(MK_MR_AUX, 0);
        return microkit_msginfo_new(label, MK_MRS_RSP);
    }

    memcpy(inb, reg->stage, len);
    size_t olen = 0;
    int rc = oc_vault_op(&vault, op, req_fields, inb, len, rsp_fields, outb, &olen);
    ops++;

    if (rc == 0) {
        memcpy(reg->stage, outb, olen);
        microkit_mr_set(MK_MR_STATUS, MK_ST_OK);
        microkit_mr_set(MK_MR_DETAIL, rsp_fields[1]);  /* key id / validity */
        microkit_mr_set(MK_MR_RLEN, (uint32_t)olen);
        microkit_mr_set(MK_MR_AUX, 0);
    } else {
        errs++;
        microkit_mr_set(MK_MR_STATUS, MK_ST_ERR);
        microkit_mr_set(MK_MR_DETAIL, (uint32_t)(-rc));   /* positive OC_ERR_* */
        microkit_mr_set(MK_MR_RLEN, 0);
        microkit_mr_set(MK_MR_AUX, 0);
    }
    return microkit_msginfo_new(label, MK_MRS_RSP);
}

void notified(microkit_channel ch) {
    if (ch == MK_VLT_CH_RNG) {
        /* entropy plane: the driver posted a fill batch; the DRBG pulls on
         * demand (next oc_ent_random), nothing to do here but count */
        rng_notifies++;
        return;
    }
    /* policy plane: vault is ppcall-driven; ring notifications are drained
     * defensively */
    static oc_msg_hdr h;
    static uint8_t pay[OC_MAX_PAYLOAD];
    uint32_t len;
    while (oc_ring_pop(&reg->up, &h, pay, &len)) {
        if ((oc_op)h.op == OC_OP_SHUTDOWN) return;
        errs++;
    }
}
