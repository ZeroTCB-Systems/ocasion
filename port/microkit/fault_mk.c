/*
 * fault_mk.c - Microkit backend for fault.h (replaces src/core/fault.c).
 *
 * On the Linux prototype, fault points are configured via the
 * OCASION_FAULT environment variable and fire deterministically inside PDs.
 * On Microkit there is no environment and no process; the injection table is
 * simply empty, so oc_fault() always returns false and the steady-state path
 * is what runs. (A future rev can set the table from an MR-encoded manifest
 * handed to the broker PD.)
 */
#include "src/core/fault.h"
#include <stdint.h>
#include <stddef.h>

void oc_fault_configure(const char *spec) {
    (void)spec;             /* no environment on Microkit: table stays empty */
}

bool oc_fault(const char *id) {
    (void)id;
    return false;
}

uint64_t oc_fault_hits(void) {
    return 0;
}
