/* test_ovm.c - loop-free VM: validation rules, bounded termination, semantics */
#include "common.h"
#include "ocasion.h"
#include "src/core/ovm.h"
#include <string.h>
#include <stdlib.h>

static uint32_t fields[OC_OVM_NFIELDS] = { 5, 2, 20, 1500, 7777, 5000, 0, 0 };
/* src=5(appd) dst=2(vault) op=20(FRAME_IN) len=1500 f0=7777 f1=5000 */

int main(void) {
    uint8_t m;

    /* semantics: EQ on src */
    oc_ovm_ins p1[] = {
        {OCVM_PUSH_FIELD, OC_FLD_SRC, 0, 0},
        {OCVM_PUSH_IMM, 0, 0, 5},
        {OCVM_EQ, 0, 0, 0},
        {OCVM_HALT, 0, 0, 0},
    };
    CHECK(oc_ovm_run(p1, 4, fields, &m) == 0 && m == 1);

    /* len bounds chain with JMPF */
    oc_ovm_ins p2[] = {
        {OCVM_PUSH_FIELD, OC_FLD_LEN, 0, 0},
        {OCVM_PUSH_IMM, 0, 0, 14},
        {OCVM_GE, 0, 0, 0},
        {OCVM_JMPF, 0, 0, 10},
        {OCVM_PUSH_FIELD, OC_FLD_LEN, 0, 0},
        {OCVM_PUSH_IMM, 0, 0, 1514},
        {OCVM_LE, 0, 0, 0},
        {OCVM_JMPF, 0, 0, 10},
        {OCVM_TRUE, 0, 0, 0},
        {OCVM_HALT, 0, 0, 0},
        {OCVM_FALSE, 0, 0, 0},
        {OCVM_HALT, 0, 0, 0},
    };
    CHECK(oc_ovm_validate(p2, 12) == 0);
    CHECK(oc_ovm_run(p2, 12, fields, &m) == 0 && m == 1);   /* 1500 in [14,1514] */
    uint32_t big_fields[OC_OVM_NFIELDS] = { 5, 2, 20, 2000, 0, 0, 0, 0 };
    CHECK(oc_ovm_run(p2, 12, big_fields, &m) == 0 && m == 0);

    /* OR chain on op list */
    oc_ovm_ins p3[] = {
        {OCVM_PUSH_FIELD, OC_FLD_OP, 0, 0},
        {OCVM_PUSH_IMM, 0, 0, 11},
        {OCVM_EQ, 0, 0, 0},
        {OCVM_PUSH_FIELD, OC_FLD_OP, 0, 0},
        {OCVM_PUSH_IMM, 0, 0, 20},
        {OCVM_EQ, 0, 0, 0},
        {OCVM_OR, 0, 0, 0},
        {OCVM_HALT, 0, 0, 0},
    };
    CHECK(oc_ovm_run(p3, 8, fields, &m) == 0 && m == 1);

    /* validator: backward JMPF rejected */
    oc_ovm_ins back[] = {
        {OCVM_TRUE, 0, 0, 0},
        {OCVM_JMPF, 0, 0, 0},
        {OCVM_HALT, 0, 0, 0},
    };
    CHECK(oc_ovm_validate(back, 3) == -1);

    /* validator: unknown opcode rejected */
    oc_ovm_ins unk[] = { {200, 0, 0, 0}, {OCVM_HALT, 0, 0, 0} };
    CHECK(oc_ovm_validate(unk, 2) == -1);

    /* validator: missing HALT rejected */
    oc_ovm_ins nohalt[] = { {OCVM_TRUE, 0, 0, 0} };
    CHECK(oc_ovm_validate(nohalt, 1) == -1);

    /* unvalidated garbage must not crash and must terminate (VM self-bounds) */
    srand(12345);
    for (int t = 0; t < 20000; t++) {
        oc_ovm_ins junk[32];
        unsigned n = (unsigned)(rand() % 32) + 1;
        for (unsigned i = 0; i < n; i++) {
            uint32_t r = ((uint32_t)rand() << 16) ^ (uint32_t)rand();
            junk[i].op  = (uint8_t)(r & 0xFF);
            junk[i].a   = (uint8_t)((r >> 8) & 0xFF);
            junk[i].b   = (uint16_t)((r >> 16) & 0xFFFF);
            junk[i].imm = rand();
        }
        int rc = oc_ovm_run(junk, n, fields, &m);
        CHECK(rc == 0 || rc == -1);     /* bounded, no crash */
    }

    return TEST_RESULT("test_ovm");
}
