/*
 * fake_microkit.h - host-side stand-in for the Microkit SDK's microkit.h.
 *
 * Purpose: typecheck and reason about the Microkit port PDs on Linux WITHOUT
 * the SDK ("make microkit-sim"). API surface matches the REAL SDK 2.4.0
 * header (board/qemu_virt_aarch64/debug/include/microkit.h):
 *   typedef unsigned int microkit_channel;
 *   typedef seL4_MessageInfo_t microkit_msginfo;   (label + length)
 *   microkit_msginfo_new(label, count)             -- 2 args
 *   microkit_mr_set / microkit_mr_get              -- MR indices
 *   void init(void); void notified(ch);
 *   microkit_msginfo protected(ch, msginfo);       -- PPC handler
 *   microkit_dbg_puts / put8 / put32
 *   extern char microkit_name[64];
 *
 * The stub only provides declarations + sequential host semantics; it does
 * NOT implement seL4. The sim drives PDs by calling init()/notified()/
 * protected() directly from a harness.
 */
#ifndef FAKE_MICROKIT_H
#define FAKE_MICROKIT_H

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

typedef uint64_t seL4_Word;
typedef uint8_t  seL4_Uint8;
typedef uint16_t seL4_Uint16;
typedef uint32_t seL4_Uint32;
typedef uint64_t seL4_Uint64;
typedef unsigned int microkit_channel;
typedef unsigned int microkit_child;

/* mimic seL4_MessageInfo_t (plain value struct: label + length) */
typedef struct microkit_msginfo {
    seL4_Word label;
    seL4_Word count;
} microkit_msginfo;

#define MICROKIT_MAX_CHANNELS 62
#define MICROKIT_PD_NAME_LENGTH 64

extern char microkit_name[MICROKIT_PD_NAME_LENGTH]; /* defined by sim harness */

/* message registers (per-PD; in the real kernel they transfer via IPC) */
#define MICROKIT_MR_MAX 120
static seL4_Word g_mr[MICROKIT_MR_MAX];
static inline void microkit_mr_set(seL4_Uint8 i, seL4_Word v) {
    if (i < MICROKIT_MR_MAX) g_mr[i] = v;
}
static inline seL4_Word microkit_mr_get(seL4_Uint8 i) {
    return (i < MICROKIT_MR_MAX) ? g_mr[i] : 0;
}

static inline microkit_msginfo microkit_msginfo_new(seL4_Word label, seL4_Uint16 count) {
    microkit_msginfo mi = { label, count };
    return mi;
}
static inline seL4_Word microkit_msginfo_get_label(microkit_msginfo mi) { return mi.label; }
static inline seL4_Word microkit_msginfo_get_count(microkit_msginfo mi) { return mi.count; }

/* in the fake: notify/ppcall are no-ops that log (the sim drives PDs by
 * calling init()/notified()/protected() handlers directly) */
static inline void microkit_notify(microkit_channel ch) { (void)ch; }
static inline microkit_msginfo microkit_ppcall(microkit_channel ch, microkit_msginfo mi) {
    (void)ch;
    return mi;
}

/* IRQ-capability channels (real kernel: bound notification + ack; fake: noop).
 * API matches the real SDK 2.4.0 header (microkit_irq_ack, static inline
 * there). Used by the timer driver PD for the generic-timer PPI. */
static inline void microkit_irq_ack(microkit_channel ch) { (void)ch; }

/* Parent/child fault plane (real SDK 2.4.0: static inline in microkit.h).
 * A CHILD PD's fault is delivered to the parent PD's fault() entry point:
 *   seL4_Bool fault(microkit_child child, microkit_msginfo msginfo,
 *                   microkit_msginfo *reply_msginfo);
 * The parent restarts (microkit_pd_restart - sets the child's PC, crt0 at
 * the entry re-inits the stack) or stops (microkit_pd_stop) the child.
 * Fake semantics: no-ops (the sim harness calls init()/notified() itself). */
typedef int seL4_Bool;
#define seL4_True  1
#define seL4_False 0
static inline void microkit_pd_restart(microkit_child pd, seL4_Word entry_point) {
    (void)pd; (void)entry_point;
}
static inline void microkit_pd_stop(microkit_child pd) { (void)pd; }
static inline void microkit_pd_resume(microkit_child pd) { (void)pd; }

/* the real SDK header declares the entry point; mirror that so a PD that
 * defines fault() typechecks against both headers without warnings */
seL4_Bool fault(microkit_child child, microkit_msginfo msginfo,
                microkit_msginfo *reply_msginfo);

/* debug console -> stderr on host */
static inline void microkit_dbg_putc(int c) { fputc(c, stderr); }
static inline void microkit_dbg_puts(const char *s) { fputs(s, stderr); }
static inline void microkit_dbg_put8(seL4_Uint8 x) { printf("%u", (unsigned)x); }
static inline void microkit_dbg_put32(seL4_Uint32 x) { printf("%u", (unsigned)x); }

#endif /* FAKE_MICROKIT_H */
