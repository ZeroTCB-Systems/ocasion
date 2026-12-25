/* fuzz_policy.c - ruleset text fuzz target: compiler must be crash-free and
 * fail-closed (error message on reject, compiled set always validates). */
#include "ocasion.h"
#include "../src/core/policy.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

int oc_fuzz_policy(const uint8_t *data, size_t size) {
    if (size > 16384) return 0;
    char *text = (char *)malloc(size + 1);
    if (!text) return 0;
    memcpy(text, data, size);
    text[size] = 0;

    oc_policy_set set;
    char err[192];
    int rc = oc_policy_compile_text(text, &set, err, sizeof err);
    if (rc == 0) {
        if (oc_policy_validate(&set)) { free(text); return 1; }  /* invariant */
        oc_policy_enf e;
        oc_policy_enf_init(&e, &set);
        uint32_t f4[OC_MAX_FIELDS] = {0, 0, 0, 0}, rid = 0;
        oc_verdict v = oc_policy_check(&e, OC_PD_APPD, OC_PD_NETIN, OC_OP_FRAME_IN, 100, f4, &rid);
        if (rid && (v == OC_VERDICT_NO_POLICY || v == OC_VERDICT_NO_ENGINE)) { free(text); return 1; }
    } else {
        if (!err[0]) { free(text); return 1; }  /* reject must carry a reason */
    }
    free(text);
    return 0;
}

#ifdef OC_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    return oc_fuzz_policy(data, size);
}
#endif
