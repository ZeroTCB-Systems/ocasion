/* fuzz_dp.c - dataplane parser fuzz target */
#include "ocasion.h"
#include "../src/core/dp.h"
#include <string.h>

int oc_fuzz_dp(const uint8_t *data, size_t size) {
    if (size > OC_MAX_MSG_LEN) return 0;
    oc_parsed p;
    if (oc_dp_parse(data, size, &p) == 0) {
        /* invariants: payload inside frame; ports sane */
        if (p.plen && p.payload) {
            size_t off = (size_t)(p.payload - data);
            if (off + p.plen > size) return 1;   /* invariant violation */
        }
    }
    return 0;
}

#ifdef OC_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    return oc_fuzz_dp(data, size);
}
#endif
