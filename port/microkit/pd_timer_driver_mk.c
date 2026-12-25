/*
 * pd_timer_driver_mk.c - Microkit port: sDDF-shaped timer DRIVER PD.
 *
 * The only PD in the image that touches the ARM generic timer hardware.
 * Upstream sDDF puts exactly this shape in the timer subsystem: a driver PD
 * owns the device (here: the non-secure physical timer CNTP + its PPI), a
 * server PD owns client policy, and clients never see the hardware.
 *
 * Why the physical timer: on qemu_virt_aarch64, seL4 runs at EL2 and traps
 * EL1 accesses to the VIRTUAL counter (cntvct_el0 faults - see PORT_NOTES.md
 * "Microkit API facts" #3), while the physical counter/registers are
 * left to native PDs (CNTHCTL_EL2.EL1PCTEN/EL1PCEN enabled). The physical
 * timer's interrupt is PPI 30 (CNTPNSIRQ, level-high); the SDF grants it via
 * <irq irq="30" id="0" trigger="level" ppi="true"/>.
 *
 * Interface (ppcall from the timer server PD):
 *   SET_DEADLINE  MR0/MR1 = absolute CNTPCT ticks (lo/hi) -> arms CNTP_CVAL,
 *                 enables CNTP_CTL (unmasked); reply MR0 = status
 *   GET_TIME      reply MR0/MR1 = current counter ticks (lo/hi)
 * IRQ (notification on ch MK_TMR_CH_IRQ): mask the timer, acknowledge the
 *   IRQ, notify the server. The server re-arms (free-running deadlines).
 *
 * One-shot by design: after every fired deadline the timer stays masked
 * until the next SET_DEADLINE. A stopped server therefore stops the ticks
 * instead of spinning the interrupt - fail-visible, not fail-loud.
 */
#include "mk_common.h"
#include "src/core/log.h"
#include "src/core/fault.h"
#include <stdint.h>

#define OC_TMR_IRQ_PPI 30u   /* CNTPNSIRQ - non-secure physical timer PPI */

/* CNTPCTL_EL0 bits */
#define CNT_CTL_ENABLE 0x1ull
#define CNT_CTL_IMASK  0x2ull

#if defined(__aarch64__)
static inline uint64_t rd_cntfrq(void) {
    uint64_t v;
    __asm__ volatile ("mrs %0, cntfrq_el0" : "=r"(v));
    return v;
}

static inline uint64_t rd_cntpct(void) {
    uint64_t v;
    __asm__ volatile ("mrs %0, cntpct_el0" : "=r"(v));
    return v;
}

static inline void arm_deadline(uint64_t when) {
    __asm__ volatile ("msr cntp_cval_el0, %0" :: "r"(when));
    __asm__ volatile ("isb");
    __asm__ volatile ("msr cntp_ctl_el0, %0" :: "r"(CNT_CTL_ENABLE));
    __asm__ volatile ("isb");
}

static inline void disarm(void) {
    __asm__ volatile ("msr cntp_ctl_el0, %0" :: "r"(CNT_CTL_IMASK));
    __asm__ volatile ("isb");
}
#else
/* host typecheck path (x86 gcc): the aarch64 timer registers do not exist
 * there; the sim never drives a hardware driver PD, so stubs are enough. */
static inline uint64_t rd_cntfrq(void) { return 62500000ull; }
static inline uint64_t rd_cntpct(void) { return 0; }
static inline void arm_deadline(uint64_t when) { (void)when; }
static inline void disarm(void) { }
#endif

void init(void) {
    oc_fault_configure(NULL);
    uint64_t freq = rd_cntfrq();
    if (!freq) freq = 62500000ull;         /* never divide by zero */
    disarm();
    oc_log("timer-drv", "booted: generic timer CNTP owner, freq=%u kHz, irq=%u (ppi, level)",
           (unsigned)(freq / 1000u), OC_TMR_IRQ_PPI);
    /* stays disarmed until the server's first SET_DEADLINE */
}

microkit_msginfo protected(microkit_channel ch, microkit_msginfo info) {
    seL4_Word label = microkit_msginfo_get_label(info);

    if (ch != (microkit_channel)MK_TMR_CH_DRV) {
        /* only the timer server may call us */
        oc_log("timer-drv", "ppcall on unexpected channel %u - refused", (unsigned)ch);
        microkit_mr_set(0, MK_TMR_ST_ERR);
        return microkit_msginfo_new(label, 1);
    }

    if (label == MK_DLBL_SET_DEADLINE) {
        uint64_t when = (uint64_t)microkit_mr_get(0)
                      | ((uint64_t)microkit_mr_get(1) << 32);
        arm_deadline(when);
        microkit_mr_set(0, MK_TMR_ST_OK);
        return microkit_msginfo_new(label, 1);
    }

    if (label == MK_DLBL_GET_TIME) {
        uint64_t now = rd_cntpct();
        microkit_mr_set(0, (uint32_t)(now & 0xffffffffu));
        microkit_mr_set(1, (uint32_t)(now >> 32));
        return microkit_msginfo_new(label, 2);
    }

    microkit_mr_set(0, MK_TMR_ST_ERR);
    return microkit_msginfo_new(label, 1);
}

void notified(microkit_channel ch) {
    if (ch != (microkit_channel)MK_TMR_CH_IRQ) return;   /* nothing else exists */

    /* mask first: the physical timer keeps its interrupt asserted until the
     * comparator moves or IMASK is set - acknowledging a live level would
     * immediately re-fire */
    disarm();
    microkit_irq_ack(ch);                                /* SDK 2.4.0 API */
    microkit_notify(MK_TMR_CH_DRV);                      /* server re-arms */
}
