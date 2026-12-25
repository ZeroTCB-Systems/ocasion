/* fuzz_ovm.c - policy VM fuzz target: unvalidated programs must terminate
 * safely (bounded steps, no OOB), validated programs must return 0. */
#include "ocasion.h"
#include "../src/core/ovm.h"
#include <string.h>

int oc_fuzz_ovm(const uint8_t *data, size_t size) {
    static const uint32_t fields[OC_OVM_NFIELDS] = {5, 2, 20, 1500, 7777, 5000, 0, 0};
    if (size < 8 || size > 8 * OC_OVM_MAX_INS) return 0;
    unsigned n = (unsigned)(size / 8);
    oc_ovm_ins prog[OC_OVM_MAX_INS];
    for (unsigned i = 0; i < n; i++) {
        prog[i].op  = data[8 * i + 0];
        prog[i].a   = data[8 * i + 1];
        prog[i].b   = (uint16_t)(data[8 * i + 2] | (data[8 * i + 3] << 8));
        prog[i].imm = (uint32_t)data[8 * i + 4] | ((uint32_t)data[8 * i + 5] << 8)
                    | ((uint32_t)data[8 * i + 6] << 16) | ((uint32_t)data[8 * i + 7] << 24);
    }
    uint8_t m = 0;
    if (oc_ovm_validate(prog, n) == 0) {
        if (oc_ovm_run(prog, n, fields, &m) != 0) return 1;  /* validated must run clean */
        if (m > 1) return 1;
    } else {
        /* unvalidated: must still terminate (bounded) without crash */
        oc_ovm_run(prog, n, fields, &m);
    }
    return 0;
}

#ifdef OC_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    return oc_fuzz_ovm(data, size);
}
#endif
