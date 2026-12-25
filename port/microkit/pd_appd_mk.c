/*
 * pd_appd_mk.c - Microkit port: application PD + demo driver.
 *
 * Demonstrates both paths through the broker:
 *   1. ppcall path:  PING (policy allow), vault SEAL/OPEN roundtrip (real
 *      symmetric crypto in the vault PD), KEM_ENCAP (real ML-KEM-768 with the
 *      liboqs backend; NOCRYPTO on the stub/sym backend),
 *      SEAL with an unknown key (expected NOKEY), and a policy DENY
 *      (vault op PING has no matching rule - fail-closed).
 *   2. ring path:    UDP_DELIVER arrives via broker from dataplane; appd
 *      echoes it as UDP_SEND (which dataplane rebuilds into a wire frame).
 *
 * appd has exactly ONE channel (to the broker). It cannot reach vault,
 * netin or dataplane even in principle.
 */
#include "mk_common.h"
#include "ocasion.h"
#include "src/core/log.h"
#include <string.h>
#include "src/core/fault.h"

uint64_t oc_reg_broker;      /* patched by the microkit tool (setvar_vaddr) */

static mk_region *reg;
static uint64_t delivered, echoed;

static const char DEMO_SECRET[] = "ocasion-vault-demo-secret";

/* set request MRs and ppcall the broker */
static microkit_msginfo vault_call(uint32_t op, const uint32_t *fields,
                                   const void *payload, uint32_t len) {
    microkit_mr_set(MK_MR_OP, op);
    microkit_mr_set(MK_MR_F0, fields ? fields[0] : 0);
    microkit_mr_set(MK_MR_F1, fields ? fields[1] : 0);
    microkit_mr_set(MK_MR_F2, fields ? fields[2] : 0);
    microkit_mr_set(MK_MR_F3, fields ? fields[3] : 0);
    microkit_mr_set(MK_MR_LEN, len);
    if (len && payload) memcpy(reg->stage, payload, len);
    return microkit_ppcall(MK_CH_BROKER, microkit_msginfo_new(MK_LBL_VAULT_OP, MK_MRS_REQ));
}

static const char *mk_st_name(uint32_t st) {
    switch (st) {
    case MK_ST_OK:   return "OK";
    case MK_ST_ERR:  return "ERR";
    case MK_ST_DENY: return "DENY";
    default:         return "BAD";
    }
}

static void demo_vault_ops(void) {
    static uint8_t sealed[OC_MAX_PAYLOAD];

    /* 1. PING through the policy gate */
    microkit_msginfo r = microkit_ppcall(MK_CH_BROKER,
                                         microkit_msginfo_new(MK_LBL_PING, 0));
    oc_log("appd-mk", "PING: %s",
           microkit_msginfo_get_label(r) == MK_LBL_PING ? "OK (allowed by policy)"
                                                        : "FAILED");

    /* 2. SEAL kid=0. With the liboqs backend no key slot exists at boot -
     * the vault refuses with NOKEY (fail-closed; KEM_ENCAP creates one below).
     * On the old symmetric-only backend a boot demo key was provisioned and
     * this same code path succeeds. */
    uint32_t f0[1] = {0};
    r = vault_call(OC_OP_SEAL, f0, DEMO_SECRET, sizeof DEMO_SECRET - 1);
    uint32_t st = (uint32_t)microkit_mr_get(MK_MR_STATUS);
    uint32_t kid = (uint32_t)microkit_mr_get(MK_MR_DETAIL);
    uint32_t rlen = (uint32_t)microkit_mr_get(MK_MR_RLEN);
    if (st == MK_ST_OK && rlen && rlen <= sizeof sealed) {
        memcpy(sealed, reg->stage, rlen);
        oc_log("appd-mk", "SEAL: OK kid=%u ct=%uB (chacha20+HMAC-SHA256 in vault PD)",
               kid, rlen);
    } else if (st == MK_ST_ERR && kid == OC_ERR_NOKEY) {
        oc_log("appd-mk", "SEAL: ERR detail=OC_ERR_NOKEY (expected: key slots are vault-private, created only by KEM_ENCAP)");
        rlen = 0;
    } else {
        oc_log("appd-mk", "SEAL: %s detail=%u", mk_st_name(st), kid);
        rlen = 0;
    }

    /* 3. OPEN roundtrip */
    if (rlen) {
        uint32_t fkid[1] = {kid};
        r = vault_call(OC_OP_OPEN, fkid, sealed, rlen);
        st = (uint32_t)microkit_mr_get(MK_MR_STATUS);
        uint32_t olen = (uint32_t)microkit_mr_get(MK_MR_RLEN);
        if (st == MK_ST_OK &&
            olen == sizeof DEMO_SECRET - 1 &&
            memcmp(reg->stage, DEMO_SECRET, olen) == 0) {
            oc_log("appd-mk", "OPEN: OK roundtrip verified (%uB plaintext matches)", olen);
        } else {
            oc_log("appd-mk", "OPEN: %s olen=%u (MISMATCH?)", mk_st_name(st), olen);
        }
    }

    /* 4. KEM_ENCAP: real ML-KEM-768 (cross-compiled liboqs inside the vault
     * PD): ciphertext rides back through the broker stage, key id in detail.
     * The derived shared secret stays inside the vault PD. */
    r = vault_call(OC_OP_KEM_ENCAP, NULL, NULL, 0);
    {
        uint32_t kst = (uint32_t)microkit_mr_get(MK_MR_STATUS);
        uint32_t klen = (uint32_t)microkit_mr_get(MK_MR_RLEN);
        uint32_t kkid = (uint32_t)microkit_mr_get(MK_MR_DETAIL);
        oc_log("appd-mk", "KEM_ENCAP: %s ct=%uB kid=%u (%s)", mk_st_name(kst), klen, kkid,
               kst == MK_ST_OK
                   ? (klen == 1088u
                       ? "real ML-KEM-768 encaps (liboqs aarch64-none-elf)"
                       : "unexpected ct length")
                   : "NOCRYPTO: only expected on the stub/sym backend");

        /* 4b. SEAL/OPEN roundtrip over the ML-KEM-derived key: proves the
         * vault-private shared secret created by ML-KEM encapsulation drives
         * the real ChaCha20 + HMAC-SHA256 path end to end. */
        if (kst == MK_ST_OK && klen == 1088u) {
            uint32_t fkid[1] = {kkid};
            r = vault_call(OC_OP_SEAL, fkid, DEMO_SECRET, sizeof DEMO_SECRET - 1);
            uint32_t sst = (uint32_t)microkit_mr_get(MK_MR_STATUS);
            uint32_t srlen = (uint32_t)microkit_mr_get(MK_MR_RLEN);
            if (sst == MK_ST_OK && srlen && srlen <= sizeof sealed) {
                memcpy(sealed, reg->stage, srlen);
                oc_log("appd-mk", "SEAL kid=%u (ML-KEM-derived ss): OK ct=%uB (chacha20+HMAC-SHA256 in vault PD)",
                       kkid, srlen);

                r = vault_call(OC_OP_OPEN, fkid, sealed, srlen);
                uint32_t ost = (uint32_t)microkit_mr_get(MK_MR_STATUS);
                uint32_t olen = (uint32_t)microkit_mr_get(MK_MR_RLEN);
                if (ost == MK_ST_OK &&
                    olen == sizeof DEMO_SECRET - 1 &&
                    memcmp(reg->stage, DEMO_SECRET, olen) == 0) {
                    oc_log("appd-mk", "OPEN: OK roundtrip verified (ML-KEM-derived key, %uB plaintext matches)", olen);
                } else {
                    oc_log("appd-mk", "OPEN: %s olen=%u (MISMATCH?)", mk_st_name(ost), olen);
                }
            } else {
                oc_log("appd-mk", "SEAL (ML-KEM-derived key): %s detail=%u", mk_st_name(sst),
                       (uint32_t)microkit_mr_get(MK_MR_DETAIL));
            }
        }
    }

    /* 5. SEAL with unknown key -> expected NOKEY from the vault itself */
    uint32_t fbad[1] = {5};
    r = vault_call(OC_OP_SEAL, fbad, DEMO_SECRET, sizeof DEMO_SECRET - 1);
    oc_log("appd-mk", "SEAL kid=5: %s detail=%u (%s)",
           mk_st_name((uint32_t)microkit_mr_get(MK_MR_STATUS)),
           (uint32_t)microkit_mr_get(MK_MR_DETAIL),
           (uint32_t)microkit_mr_get(MK_MR_DETAIL) == OC_ERR_NOKEY
               ? "expected: key slots are vault-private" : "unexpected");

    /* 6. policy DENY: op PING has no appd->vault rule (fail-closed) */
    uint32_t none[1] = {0};
    r = vault_call(OC_OP_PING, none, NULL, 0);
    st = (uint32_t)microkit_mr_get(MK_MR_STATUS);
    oc_log("appd-mk", "VAULT op=PING: %s verdict=%s rule=%u (broker refused)",
           mk_st_name(st),
           st == MK_ST_DENY ? oc_verdict_name((oc_verdict)microkit_mr_get(MK_MR_DETAIL)) : "-",
           (uint32_t)microkit_mr_get(MK_MR_AUX));

    oc_log("appd-mk", "ppcall demo complete; UDP echo path active");
}

void init(void) {
    oc_fault_configure(NULL);
    reg = mk_region_of(oc_reg_broker);
    oc_ring_init(&reg->up);   /* up ring before first use (see pd_dataplane_mk.c) */
    oc_log("appd-mk", "booted on PD '%s' (single channel -> broker)", microkit_name);
    demo_vault_ops();
}

void notified(microkit_channel ch) {
    (void)ch;   /* single channel: id 0 -> broker */
    static oc_msg_hdr h;
    static uint8_t pay[OC_MAX_PAYLOAD];
    uint32_t len;
    while (oc_ring_pop(&reg->down, &h, pay, &len)) {
        if ((oc_op)h.op == OC_OP_SHUTDOWN) return;
        if ((oc_op)h.op == OC_OP_UDP_DELIVER) {
            /* demo fault point (the Microkit analog of the prototype's
             * OCASION_FAULT injection): a UDP datagram whose payload is
             * exactly MK_CRASH_TRIGGER crashes this PD on purpose so the
             * broker's restart policy can be demonstrated live - see
             * scripts/crash_demo.sh and PORT_NOTES §11. Checked BEFORE the
             * echo path so the trigger datagram is consumed by the fault. */
            if (len == sizeof MK_CRASH_TRIGGER - 1 &&
                memcmp(pay, MK_CRASH_TRIGGER, len) == 0) {
                oc_log("appd-mk", "demo fault point hit - crashing appd PD on purpose (containment demo)");
                *(volatile uint32_t *)0 = 0xdeadbeefu;   /* deliberate data fault */
            }
            delivered++;
            oc_log("appd-mk", "UDP %u->%u (%uB) - echoing via dataplane",
                   h.fields[0], h.fields[1], len);

            /* reply path goes back through broker -> dataplane -> netin */
            oc_msg_hdr m = oc_msg_new(OC_PD_APPD, OC_PD_DATAPLANE, OC_OP_UDP_SEND,
                                      h.seq, len);
            m.fields[0] = h.fields[1];   /* src port = 7777 (server side) */
            m.fields[1] = h.fields[0];   /* dst port = client's */
            m.fields[2] = h.fields[3];   /* ip src = gateway   */
            m.fields[3] = h.fields[2];   /* ip dst = client    */
            while (!oc_ring_push(&reg->up, &m, pay)) ;
            echoed++;
            microkit_notify(MK_CH_BROKER);
            continue;
        }
    }
}
