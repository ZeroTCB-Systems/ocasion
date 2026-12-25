/* ovm.c - loop-free policy bytecode VM */
#include "ovm.h"

int oc_ovm_validate(const oc_ovm_ins *prog, uint32_t prog_len) {
    if (prog_len == 0 || prog_len > OC_OVM_MAX_INS) return -1;
    for (uint32_t i = 0; i < prog_len; i++) {
        switch (prog[i].op) {
        case OCVM_PUSH_FIELD:
            if (prog[i].a >= OC_OVM_NFIELDS) return -1;
            break;
        case OCVM_JMPF:
            /* forward-only jumps: termination guaranteed (target in imm) */
            if (prog[i].imm <= i || prog[i].imm >= prog_len) return -1;
            break;
        case OCVM_PUSH_IMM: case OCVM_EQ: case OCVM_LT: case OCVM_GT:
        case OCVM_LE: case OCVM_GE: case OCVM_AND: case OCVM_OR:
        case OCVM_NOT: case OCVM_TRUE: case OCVM_FALSE: case OCVM_BAND:
        case OCVM_HALT:
            break;
        default:
            return -1;              /* unknown opcode: fail-closed */
        }
    }
    /* must end with HALT */
    if (prog[prog_len - 1].op != OCVM_HALT) return -1;
    return 0;
}

int oc_ovm_run(const oc_ovm_ins *prog, uint32_t prog_len,
               const uint32_t fields[OC_OVM_NFIELDS], uint8_t *match) {
    uint32_t stack[OC_OVM_MAX_STACK];
    uint32_t sp = 0, pc = 0, steps = 0;

    if (prog_len == 0 || prog_len > OC_OVM_MAX_INS) return -1;
    for (;;) {
        if (++steps > OC_OVM_MAX_STEPS) return -1;      /* bounded */
        if (pc >= prog_len) return -1;                  /* ran off end */
        const oc_ovm_ins *in = &prog[pc];
        switch (in->op) {
        case OCVM_PUSH_FIELD:
            if (sp >= OC_OVM_MAX_STACK) return -1;
            stack[sp++] = fields[in->a & 7u];
            pc++;
            break;
        case OCVM_PUSH_IMM:
            if (sp >= OC_OVM_MAX_STACK) return -1;
            stack[sp++] = in->imm;
            pc++;
            break;
        case OCVM_EQ: case OCVM_LT: case OCVM_GT: case OCVM_LE: case OCVM_GE: {
            if (sp < 2) return -1;
            uint32_t b = stack[--sp], a = stack[--sp];
            bool r = (in->op == OCVM_EQ) ? (a == b)
                   : (in->op == OCVM_LT) ? (a < b)
                   : (in->op == OCVM_GT) ? (a > b)
                   : (in->op == OCVM_LE) ? (a <= b) : (a >= b);
            if (sp >= OC_OVM_MAX_STACK) return -1;
            stack[sp++] = r ? 1u : 0u;
            pc++;
            break;
        }
        case OCVM_BAND: {
            if (sp < 2) return -1;
            uint32_t mask = stack[--sp], val = stack[--sp];
            if (sp >= OC_OVM_MAX_STACK) return -1;
            stack[sp++] = val & mask;
            pc++;
            break;
        }
        case OCVM_AND: case OCVM_OR: {
            if (sp < 2) return -1;
            uint32_t b = stack[--sp], a = stack[--sp];
            if (sp >= OC_OVM_MAX_STACK) return -1;
            stack[sp++] = (in->op == OCVM_AND) ? (a & b) : (a | b);
            pc++;
            break;
        }
        case OCVM_NOT:
            if (sp < 1) return -1;
            stack[sp - 1] = stack[sp - 1] ? 0u : 1u;
            pc++;
            break;
        case OCVM_TRUE:
            if (sp >= OC_OVM_MAX_STACK) return -1;
            stack[sp++] = 1u;
            pc++;
            break;
        case OCVM_FALSE:
            if (sp >= OC_OVM_MAX_STACK) return -1;
            stack[sp++] = 0u;
            pc++;
            break;
        case OCVM_JMPF:
            if (sp < 1) return -1;
            if (stack[--sp] == 0) {
                if (in->imm <= pc || in->imm >= prog_len) return -1; /* belt+braces */
                pc = in->imm;
            } else {
                pc++;
            }
            break;
        case OCVM_HALT:
            if (sp < 1) return -1;
            *match = stack[sp - 1] ? 1u : 0u;
            return 0;
        default:
            return -1;
        }
    }
}
