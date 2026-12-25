/*
 * ovm.h - Ocasion Policy VM: a loop-free bytecode machine for policy rules.
 *
 * Security properties by construction:
 *   - no backward jumps (JMPF target must be strictly forward) => guaranteed
 *     termination, bounded by OC_OVM_MAX_STEPS
 *   - fixed stack depth OC_OVM_MAX_STACK, fixed program length => no malloc
 *   - every instruction is a fixed-size 8-byte word => auditable encoding
 */
#ifndef OC_OVM_H
#define OC_OVM_H

#include "ocasion.h"

#define OC_OVM_MAX_INS      256
#define OC_OVM_MAX_STACK    16
#define OC_OVM_MAX_STEPS    1024

/* field indices visible to the VM (8 u32 values) */
#define OC_FLD_SRC     0
#define OC_FLD_DST     1
#define OC_FLD_OP      2
#define OC_FLD_LEN     3
#define OC_FLD_F0      4
#define OC_FLD_F1      5
#define OC_FLD_F2      6
#define OC_FLD_F3      7
#define OC_OVM_NFIELDS 8

typedef enum {
    OCVM_PUSH_FIELD = 1,   /* a = field index                    */
    OCVM_PUSH_IMM   = 2,   /* imm = constant                     */
    OCVM_EQ         = 3,   /* pop b, pop a, push (a == b)        */
    OCVM_LT         = 4,   /* push (a <  b)                      */
    OCVM_GT         = 5,   /* push (a >  b)                      */
    OCVM_LE         = 6,   /* push (a <= b)                      */
    OCVM_GE         = 7,   /* push (a >= b)                      */
    OCVM_AND        = 8,
    OCVM_OR         = 9,
    OCVM_NOT        = 10,
    OCVM_JMPF       = 11,  /* pop cond; if false, pc = a (must be > current pc) */
    OCVM_TRUE       = 12,
    OCVM_FALSE      = 13,
    OCVM_BAND       = 14,  /* pop mask, pop val, push val & mask */
    OCVM_HALT       = 15
} ocvm_op;

typedef struct oc_ovm_ins {
    uint8_t  op;
    uint8_t  a;
    uint16_t b;
    uint32_t imm;
} oc_ovm_ins;   /* 8 bytes */

/* run one rule program; returns 0 and *match in {0,1}, or -1 on VM fault */
int oc_ovm_run(const oc_ovm_ins *prog, uint32_t prog_len,
               const uint32_t fields[OC_OVM_NFIELDS], uint8_t *match);

/* validate a program without running it (forward jumps, known opcodes) */
int oc_ovm_validate(const oc_ovm_ins *prog, uint32_t prog_len);

#endif /* OC_OVM_H */
