/*
 * gen_kat.c - regenerate the DRBG startup known-answer vector.
 *
 * Compiles the ACTUAL mk_entropy.c (host build against fake_microkit.h) and
 * prints oc_ent_kat_reference() output as the byte sequence to embed in
 * OC_ENT_KAT_EXPECTED (port/microkit/mk_entropy.h). Run from the tree root:
 *
 *   gcc -O2 -std=gnu11 -D_GNU_SOURCE -Wall \
 *       -Iinclude -Isrc -I. \
 *       -Iport/microkit -Doc_TARGET_MICROKIT -DCONFIG_ARCH_AARCH64 \
 *       -Iport/microkit/sddf/include/microkit-sim -Iport/microkit/sddf/include \
 *       scripts/gen_kat.c port/microkit/mk_entropy.c \
 *       src/crypto/sha256.c src/crypto/chacha20.c src/core/log.c \
 *       -o bin/gen_kat && ./bin/gen_kat
 *
 * The construction is only ever changed together with a regenerated vector
 * (tests/test_ent_health.c asserts embedded == recomputed, so a stale
 * constant cannot pass the suite silently).
 */
#include <stdio.h>
#include <stdint.h>
#include "mk_entropy.h"

int main(void) {
    uint8_t out[32];
    oc_ent_kat_reference(out);
    printf("KAT vector (key0=00..1f, fresh=c0..df, gen_index=0x1000, domain=KATv1):\n");
    for (int i = 0; i < 32; i++) {
        printf("0x%02x%s", out[i], (i % 8 == 7) ? ",\n" : ", ");
    }
    return 0;
}
