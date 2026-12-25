/*
 * crash.c - crash-containment policy (see crash.h).
 *
 * Policy: a child PD may crash and be restarted up to `budget` times
 * (crash #1 .. #budget -> RESTART); every fault beyond that quarantines
 * the child (QUARANTINE -> the parent stops it and the system continues
 * without it). The counter is never reset: a PD that crashes repeatedly
 * (even slowly, across hours of windows) eventually quarantines - the
 * containment story does not reward crash loops.
 */
#include "src/core/crash.h"

oc_crash_action oc_crash_decide(oc_crash_ctr *c, uint32_t budget) {
    c->crashes++;
    return (c->crashes <= budget) ? OC_CRASH_RESTART : OC_CRASH_QUARANTINE;
}

const char *oc_crash_action_name(oc_crash_action a) {
    return (a == OC_CRASH_RESTART) ? "RESTART" : "QUARANTINE";
}
