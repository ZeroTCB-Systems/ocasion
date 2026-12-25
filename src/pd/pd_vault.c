/* pd_vault.c - key-isolated crypto PD (see vault_ops.h for the logic) */
#include "pd_common.h"
#include "vault_ops.h"
#include <stdio.h>
#include <unistd.h>

int oc_pd_run(oc_ctx *c) {
    static oc_vault_state v;   /* static: fixed footprint, no stack blowout */
    if (oc_vault_init(&v)) { oc_log("vault", "init failed"); return 2; }
    oc_log("vault", "backend=%s keys=%d (sk never leaves this process)",
           oc_vault_backend(&v), v.have_kem ? OC_VAULT_MAX_KEYS : 0);

    oc_msg_hdr h;
    uint8_t pay[OC_MAX_PAYLOAD], out[OC_MAX_PAYLOAD];
    uint32_t len;
    for (;;) {
        while (oc_pd_pop(c, &h, pay, &len)) {
            if ((oc_op)h.op == OC_OP_SHUTDOWN) goto done;
            if ((oc_op)h.op == OC_OP_PING) { oc_pd_reply(c, &h, OC_OP_PING, h.fields, NULL, 0); continue; }
            uint32_t rf[OC_MAX_FIELDS];
            size_t olen = 0;
            int rc = oc_vault_op(&v, h.op, h.fields, pay, len, rf, out, &olen);
            if (rc) {
                rf[0] = (uint32_t)(-rc);   /* OC_ERR_* */
                olen = 0;
            }
            oc_pd_reply(c, &h, h.op, rf, out, (uint32_t)olen);
        }
        usleep(150);
    }
done:
    oc_log("vault", "exit: ops=%llu rejects=%llu",
           (unsigned long long)v.ops, (unsigned long long)v.rejects);
    return 0;
}
