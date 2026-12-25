/*
 * crash.h - PD crash-containment policy (shared host/target module).
 *
 * Microkit routes a CHILD PD's fault to the parent PD's fault() entry point
 * (PORT_NOTES §11). The parent then decides, per child: RESTART the child at
 * its ELF entry point while the child's crash counter is under budget,
 * QUARANTINE (pd_stop) once the budget is exceeded. A crash-looping or
 * quarantined leaf never takes the system down - the broker keeps ticking
 * and the other PDs keep serving: "PD crash != system crash".
 *
 * The decision is deliberately a pure, allocation-free state machine so the
 * SAME module runs in the broker PD on target and in the host unit test
 * (tests/test_crash.c) and BDD replay - the spec guards the policy, the
 * QEMU transcript guards the image.
 */
#ifndef OC_CRASH_H
#define OC_CRASH_H

#include <stdint.h>

/* restarts allowed per child PD before quarantine (crash #1..#BUDGET restart,
 * #BUDGET+1 quarantines). OC_VAULT_MAX_KEYS is 16 and each appd restart
 * re-runs its demo KEM_ENCAP, so the budget also keeps key-slot use bounded
 * (initial boot + 3 restarts = 4 slots out of 16). */
#define OC_CRASH_BUDGET 3u

typedef enum {
    OC_CRASH_RESTART = 0,    /* restart the child at its ELF entry point */
    OC_CRASH_QUARANTINE = 1  /* budget exceeded: stop the child, system continues */
} oc_crash_action;

typedef struct {
    uint32_t crashes;        /* total faults observed for this child */
} oc_crash_ctr;

/* count one crash for *c and return the policy decision (increments). */
oc_crash_action oc_crash_decide(oc_crash_ctr *c, uint32_t budget);

/* stable names used by the broker transcript and the BDD assertions. */
const char *oc_crash_action_name(oc_crash_action a);

#endif /* OC_CRASH_H */
