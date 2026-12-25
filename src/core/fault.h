/*
 * fault.h - deterministic fault injection for fail-safe behavior testing.
 * Spec syntax (env OCASION_FAULT): "id1=once;id2=always;id3=0.5"
 *   once   -> the first hit at this point fails, subsequent hits pass
 *   always -> every hit fails
 *   0..1   -> probability (deterministic per-process xorshift)
 */
#ifndef OC_FAULT_H
#define OC_FAULT_H

#include <stdint.h>
#include <stdbool.h>

void oc_fault_configure(const char *spec);   /* NULL => read OCASION_FAULT env */
bool oc_fault(const char *id);               /* true => injected failure NOW   */
uint64_t oc_fault_hits(void);                /* total injected failures        */

#endif /* OC_FAULT_H */
