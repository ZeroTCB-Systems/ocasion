/*
 * pd_timer_server_mk.c - Microkit port: sDDF-shaped timer SERVER PD.
 *
 * sDDF's timer subsystem shape: the driver PD owns the hardware, the server
 * owns client policy. Clients (here: the broker PD, for the policy engine's
 * 1-second rate-limit windows) register a periodic timeout by ppcall and
 * receive a notification per tick. Time VALUES are read through the driver
 * (GET_TIME ppcall chain broker -> server -> driver), so the hardware
 * counter is read by exactly one PD in the system.
 *
 * Why a server at all (and not driver->client notifications): the client
 * list, period validation and free-running deadline math are policy - they
 * belong in a PD that holds no device registers, per the sDDF driver/server
 * split. The broker's rate windows previously came from direct CNTPCT reads
 * in every PD (log_mk.c); they now advance on these ticks.
 *
 * Interface:
 *   broker -> server (ppcall): REGISTER(MR0=period_ms) / GET_TIME()
 *   server  -> driver (ppcall): SET_DEADLINE(abs ticks) / GET_TIME()
 *   driver  -> server (notification): deadline fired -> re-arm (deadline +=
 *               period - free-running, no drift) -> notify broker (tick).
 */
#include "mk_common.h"
#include "src/core/log.h"
#include "src/core/fault.h"
#include <stdint.h>

static uint64_t period_ms;         /* client-requested period            */
static uint64_t period_ticks;      /* period in hardware counter ticks   */
static uint64_t next_deadline;     /* absolute counter ticks (free-run)  */
static uint64_t ticks_delivered;
static int client_registered;

#if defined(__aarch64__)
static uint64_t rd_cntfrq(void) {
    uint64_t v;
    __asm__ volatile ("mrs %0, cntfrq_el0" : "=r"(v));
    return v ? v : 62500000ull;    /* never divide by zero */
}
#else
/* host typecheck path (x86 gcc): no timer registers on the host */
static uint64_t rd_cntfrq(void) { return 62500000ull; }
#endif

static uint32_t ticks_to_ms(uint64_t t) {
    return (uint32_t)((t * 1000ULL) / rd_cntfrq());
}

static uint64_t drv_get_time(void) {
    microkit_msginfo resp = microkit_ppcall(MK_TMR_CH_DRV,
                                            microkit_msginfo_new(MK_DLBL_GET_TIME, 0));
    (void)resp;
    return (uint64_t)microkit_mr_get(0) | ((uint64_t)microkit_mr_get(1) << 32);
}

static int drv_set_deadline(uint64_t when) {
    microkit_mr_set(0, (uint32_t)(when & 0xffffffffu));
    microkit_mr_set(1, (uint32_t)(when >> 32));
    microkit_msginfo resp = microkit_ppcall(MK_TMR_CH_DRV,
                                            microkit_msginfo_new(MK_DLBL_SET_DEADLINE, 2));
    (void)resp;
    return (uint32_t)microkit_mr_get(0) == MK_TMR_ST_OK ? 0 : -1;
}

void init(void) {
    oc_fault_configure(NULL);
    client_registered = 0;
    oc_log("timer-srv", "booted: no clients yet (driver armed on first REGISTER)");
}

microkit_msginfo protected(microkit_channel ch, microkit_msginfo info) {
    seL4_Word label = microkit_msginfo_get_label(info);

    if (ch != (microkit_channel)MK_TSR_CH_BROKER) {
        /* only the broker may call us (and it never ppcalls twice at once) */
        oc_log("timer-srv", "ppcall on unexpected channel %u - refused", (unsigned)ch);
        microkit_mr_set(0, MK_TMR_ST_ERR);
        return microkit_msginfo_new(label, 1);
    }

    if (label == MK_TLBL_REGISTER) {
        uint64_t p = (uint64_t)microkit_mr_get(0);
        if (p < 10 || p > 60000) {
            oc_log("timer-srv", "REGISTER rejected: period=%ums out of range", (unsigned)p);
            microkit_mr_set(0, MK_TMR_ST_ERR);
            return microkit_msginfo_new(label, 1);
        }
        period_ms = p;
        period_ticks = (p * rd_cntfrq() + 999u) / 1000u;   /* round up */
        next_deadline = drv_get_time() + period_ticks;
        int rc = drv_set_deadline(next_deadline);
        client_registered = (rc == 0);
        oc_log("timer-srv", "client registered: period=%ums (%u ticks, free-running)",
               (unsigned)p, (unsigned)period_ticks);
        /* snapshot the clock BEFORE touching MRs: drv_get_time()'s ppcall
         * overwrites the message registers with the driver's reply */
        uint32_t now_ms = ticks_to_ms(drv_get_time());
        microkit_mr_set(0, rc ? MK_TMR_ST_ERR : MK_TMR_ST_OK);
        microkit_mr_set(1, now_ms);
        return microkit_msginfo_new(label, 2);
    }

    if (label == MK_TLBL_GET_TIME) {
        uint64_t now = drv_get_time();
        microkit_mr_set(0, ticks_to_ms(now));
        microkit_mr_set(1, (uint32_t)(now & 0xffffffffu));
        microkit_mr_set(2, (uint32_t)(now >> 32));
        return microkit_msginfo_new(label, 3);
    }

    microkit_mr_set(0, MK_TMR_ST_ERR);
    return microkit_msginfo_new(label, 1);
}

void notified(microkit_channel ch) {
    if (ch != (microkit_channel)MK_TSR_CH_DRV) return;   /* only the driver */

    ticks_delivered++;

    if (client_registered && period_ticks) {
        next_deadline += period_ticks;                   /* free-running */
        (void)drv_set_deadline(next_deadline);
    }

    microkit_notify(MK_TSR_CH_BROKER);                   /* tick the broker */

    if (ticks_delivered <= 3 || ticks_delivered % 100 == 0) {
        oc_log("timer-srv", "tick #%u delivered to broker (period %ums)",
               (unsigned)ticks_delivered, (unsigned)period_ms);
    }
}
