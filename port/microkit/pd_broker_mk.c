/*
 * pd_broker_mk.c - Microkit port: policy broker PD (the mediation TCB).
 *
 * On Microkit there is no fork/exec/shm; channels are declared statically in
 * ocasion.system and every cross-PD interaction passes through this PD:
 *   - appd -> broker  : protected procedure calls (PING / VAULT_OP)
 *   - netin/dataplane/appd <-> broker : SPSC rings + notifications
 * The broker enforces the compiled Ocasion policy on EVERY message
 * (deny-by-default) and never forwards without a verdict.
 *
 * Structural isolation: .system grants each leaf exactly one channel, to the
 * broker. Leaves cannot address each other even in principle.
 *
 * Broker-side channel ids (from ocasion.system):
 *   1 = appd, 2 = vault, 3 = netin, 4 = dataplane
 */
#include "mk_common.h"
#include "sddf_qemu_aarch64_plat.h"   /* MK_CH_SERIAL */
#include "ocasion.h"
#include "src/core/policy.h"
#include "src/core/log.h"
#include "mk_serial.h"
#include "src/core/fault.h"
#include "src/core/crash.h"
#include <string.h>

/* region base symbols; values patched by the microkit tool (setvar_vaddr) */
uint64_t oc_reg_appd;
uint64_t oc_reg_vault;
uint64_t oc_reg_netin;
uint64_t oc_reg_dp;

extern const char oc_rules_text[];   /* embedded baseline rules (rules_embed.c) */

static oc_policy_enf enfl;
static mk_region *r_appd, *r_vault, *r_netin, *r_dp;

static uint64_t fwd, denied, spoofed, dropped;
static uint64_t to_dp, to_appd, to_netin;

/* ---- tick-driven policy clock (timer plane) ------------------------------
 * Rate-limit windows used to be derived from direct CNTPCT_EL0 reads in
 * every PD (log_mk.c oc_now_ms). They now advance on timer-server ticks:
 * the broker registers a 100ms periodic timeout at boot, refreshes its
 * policy clock per tick via the GET_TIME ppcall chain (broker -> server ->
 * driver - the driver PD is the only reader of the hardware counter), and
 * feeds it to the engine through oc_policy_set_clock(). If registration
 * ever fails, the clock transparently falls back to the boot counter so
 * windows never freeze (fail-open clock, fail-closed policy unchanged). */
static int tmr_registered;
static uint64_t tmr_ticks;
static uint32_t tmr_now_ms;
static uint64_t win_sec_last = (uint64_t)-1;
static uint64_t win_allow, win_rate;

static uint32_t broker_clock(void) {
    return tmr_registered ? tmr_now_ms : oc_now_ms();
}

/* ---- helpers ----------------------------------------------------------- */

static oc_verdict policy_gate(uint32_t src, uint32_t dst, uint32_t op,
                              uint32_t len, const uint32_t fields[OC_MAX_FIELDS],
                              uint32_t *rid) {
    oc_verdict v = oc_policy_check(&enfl, src, dst, op, len, fields, rid);
    if (v != OC_VERDICT_ALLOW) {
        denied++;
        if (v == OC_VERDICT_DENY_RATE) win_rate++;
        oc_log("broker", "DENY %s->%s op=%u len=%u verdict=%s rule=%u",
               oc_pd_name(src), oc_pd_name(dst), op, len, oc_verdict_name(v), *rid);
    } else {
        fwd++;
        win_allow++;
    }
    return v;
}

/* fill a status reply into MRs and wrap it in a msginfo */
static microkit_msginfo status_reply(seL4_Word label, uint32_t status,
                                     uint32_t detail, uint32_t rlen, uint32_t aux) {
    microkit_mr_set(MK_MR_STATUS, status);
    microkit_mr_set(MK_MR_DETAIL, detail);
    microkit_mr_set(MK_MR_RLEN, rlen);
    microkit_mr_set(MK_MR_AUX, aux);
    return microkit_msginfo_new(label, MK_MRS_RSP);
}

/* ---- fault plane: crash containment (SDF: appd/vault/netin/dataplane are
 * the broker's CHILDREN) -----------------------------------------------
 * Microkit delivers a child PD's fault (invalid memory access, illegal
 * instruction, ...) to the parent's fault() entry point - previously it
 * went to the system monitor and took the whole image down with it.
 * Policy = src/core/crash.c (the same module the host suite tests):
 * RESTART the child at its ELF entry while it is under the crash budget,
 * QUARANTINE (pd_stop) beyond it. We take the child's thread over with
 * restart/stop ourselves, so no fault reply is needed (return seL4_False,
 * the SDK hierarchy example's pattern). The broker keeps ticking and the
 * surviving PDs keep serving: PD crash != system crash.
 * Note: vault's priority (160) exceeds the broker's (150) - required by the
 * broker->vault ppcall and legal for a child; fault delivery is not
 * priority-ordered (the kernel hands the parent the fault IPC whenever the
 * parent runs; the faulting child is suspended until then). */
static oc_crash_ctr child_ctr[13];  /* indexed by microkit_child id 1..12 */

static const char *child_name(microkit_child c) {
    switch (c) {
    case MK_CHILD_APPD:          return "appd";
    case MK_CHILD_VAULT:         return "vault";
    case MK_CHILD_NETIN:         return "netin";
    case MK_CHILD_DATAPLANE:     return "dataplane";
    case MK_CHILD_ETH_DRIVER:    return "eth_driver";
    case MK_CHILD_NETCOPY:       return "netcopy";
    case MK_CHILD_NETTAP:        return "nettap";
    case MK_CHILD_TIMER_DRIVER:  return "timer_driver";
    case MK_CHILD_TIMER_SERVER:  return "timer_server";
    case MK_CHILD_RNG_DRIVER:    return "rng_driver";
    case MK_CHILD_UART_DRIVER:   return "uart_driver";
    case MK_CHILD_SERIAL_VIRT:   return "serial_virt";
    default:                     return "?";
    }
}

seL4_Bool fault(microkit_child child, microkit_msginfo msginfo,
                microkit_msginfo *reply_msginfo) {
    (void)reply_msginfo;

    /* seL4 fault kind rides the msginfo label (seL4_Fault_*). A capability
     * fault is a kernel-detected policy violation: quarantine immediately
     * instead of spending the restart budget on a child that cannot recover
     * by retrying. Other fault kinds (VM faults, ...) keep the normal
     * restart-under-budget policy. */
    seL4_Word fault_label = microkit_msginfo_get_label(msginfo);
    seL4_Word fault_count = microkit_msginfo_get_count(msginfo);
    int cap_fault = (fault_label == 1);   /* seL4_Fault_CapFault */

    int sddf_child = (child >= MK_CHILD_SDDF_FIRST && child <= MK_CHILD_SDDF_LAST);

    if (!sddf_child && (child < MK_CHILD_APPD || child > MK_CHILD_DATAPLANE)) {
        oc_log("broker", "FAULT unknown child id %u (label=%lu count=%lu): no policy, leaving stopped",
               (unsigned)child, (unsigned long)fault_label, (unsigned long)fault_count);
        return seL4_False;
    }

    /* sDDF infrastructure PDs: quarantine immediately on any fault. Their
     * restart semantics (re-priming hardware queues, refill ordering) are
     * not yet implemented, so a restart would leave half-initialized
     * hardware. Fail-closed: stop the PD, keep the broker and the surviving
     * planes running (PD crash != system crash). */
    if (sddf_child) {
        oc_log("broker", "FAULT child=%s (sDDF infra, id=%u, label=%lu): immediate quarantine, no restart",
               child_name(child), (unsigned)child, (unsigned long)fault_label);
        microkit_pd_stop(child);
        return seL4_False;
    }

    if (cap_fault) {
        oc_log("broker", "FAULT child=%s: capability fault (label=%lu) - immediate quarantine, no restart",
               child_name(child), (unsigned long)fault_label);
        microkit_pd_stop(child);
        return seL4_False;
    }

    oc_crash_action a = oc_crash_decide(&child_ctr[child], OC_CRASH_BUDGET);
    if (a == OC_CRASH_RESTART) {
        oc_log("broker", "FAULT child=%s crash#%u: RESTART (budget=%u, contained)",
               child_name(child), (unsigned)child_ctr[child].crashes,
               OC_CRASH_BUDGET);
        microkit_pd_restart(child, MK_PD_ENTRY);   /* crt0 re-inits the stack */
    } else {
        oc_log("broker", "FAULT child=%s crash#%u: QUARANTINE (budget=%u exceeded, PD stopped - system continues)",
               child_name(child), (unsigned)child_ctr[child].crashes,
               OC_CRASH_BUDGET);
        microkit_pd_stop(child);
    }
    return seL4_False;
}

/* ---- boot -------------------------------------------------------------- */

void init(void) {
    oc_fault_configure(NULL);            /* no fault injection on target */
    r_appd   = mk_region_of(oc_reg_appd);
    r_vault  = mk_region_of(oc_reg_vault);
    r_netin  = mk_region_of(oc_reg_netin);
    r_dp     = mk_region_of(oc_reg_dp);
    /* up rings are initialised by their SOLE PRODUCER (the child PD, lazily
     * at its first log line via mk_serial's relay) - the broker must NOT
     * zero them: vault (prio 160) boots and logs BEFORE broker (150), and
     * a broker-side zeroing would drop those early lines (the entropy
     * markers among them). The broker owns the down side. */
    oc_ring_init(&r_appd->down);
    oc_ring_init(&r_vault->down);
    oc_ring_init(&r_netin->down);
    oc_ring_init(&r_dp->down);

    /* static: oc_policy_set is ~136KB (64 rules x 256-ins programs) - never
     * on the stack; bss is fine (setup-time, no-malloc discipline) */
    static oc_policy_set set;
    char err[192];
    if (oc_policy_compile_text(oc_rules_text, &set, err, sizeof err)) {
        /* fail-closed: refuse to serve with a broken policy */
        oc_dbg_puts("broker|FATAL: policy compile failed: ");
        oc_dbg_puts(err);
        oc_dbg_puts("\n");
        for (;;) { /* halt */ }
    }
    oc_policy_enf_init(&enfl, &set);
    oc_log("broker", "booted: %u rules compiled (embedded baseline), regions mapped", set.n_rules);

    /* timer plane: hand the engine a tick-driven clock, then subscribe to a
     * 100ms periodic tick from the timer server (client of the timer driver
     * PD). The broker itself never reads the hardware counter for policy. */
    oc_policy_set_clock(broker_clock);
    microkit_mr_set(0, 100u);
    microkit_msginfo r = microkit_ppcall(MK_CH_TIMER,
                                         microkit_msginfo_new(MK_TLBL_REGISTER, 1));
    tmr_registered = ((uint32_t)microkit_mr_get(0) == MK_TMR_ST_OK);
    oc_log("broker", "rate windows: %s (timer server, period=100ms)",
           tmr_registered ? "tick-driven" : "boot-counter FALLBACK (timer register failed)");

    /* kick the frame pipeline: netin sees this notification after boot */
    microkit_notify(MK_CH_NETIN);
    oc_log("broker", "netin kicked - frame pipeline starting");
}

/* ---- ppcall server (appd is the only PPC client) ------------------------ */

static microkit_msginfo vault_forward(seL4_Word label, uint32_t op,
                                      const uint32_t fields[OC_MAX_FIELDS],
                                      uint32_t len) {
    /* stage payload appd -> vault (payloads don't fit in message registers) */
    mk_region *src = r_appd, *dst = r_vault;
    memcpy(dst->stage, src->stage, len);

    microkit_mr_set(MK_MR_OP, op);
    microkit_mr_set(MK_MR_F0, fields[0]);
    microkit_mr_set(MK_MR_F1, fields[1]);
    microkit_mr_set(MK_MR_F2, fields[2]);
    microkit_mr_set(MK_MR_F3, fields[3]);
    microkit_mr_set(MK_MR_LEN, len);

    microkit_msginfo resp = microkit_ppcall(MK_CH_VAULT, microkit_msginfo_new(label, MK_MRS_REQ));
    /* vault reply MRs: MR0 status, MR1 detail, MR2 rlen, MR3 aux */
    uint32_t st = (uint32_t)microkit_mr_get(MK_MR_STATUS);
    uint32_t rlen = (uint32_t)microkit_mr_get(MK_MR_RLEN);
    if (st == MK_ST_OK && rlen > 0 && rlen <= sizeof dst->stage) {
        memcpy(src->stage, dst->stage, rlen);   /* response payload vault -> appd */
    }
    return resp;
}

microkit_msginfo protected(microkit_channel ch, microkit_msginfo info) {
    seL4_Word label = microkit_msginfo_get_label(info);

    if (ch != MK_CH_APPD) {
        /* only appd may ppcall the broker (vault never calls us) */
        spoofed++;
        return status_reply(label, MK_ST_BAD, 0, 0, 0);
    }

    if (label == MK_LBL_PING) {
        uint32_t rid = 0;
        uint32_t zero[OC_MAX_FIELDS] = {0, 0, 0, 0};
        oc_verdict v = policy_gate(OC_PD_APPD, OC_PD_MONITOR, OC_OP_PING, 0, zero, &rid);
        if (v == OC_VERDICT_ALLOW) return microkit_msginfo_new(MK_LBL_PING, 0);
        return status_reply(label, MK_ST_DENY, (uint32_t)v, 0, rid);
    }

    if (label == MK_LBL_VAULT_OP) {
        uint32_t op = (uint32_t)microkit_mr_get(MK_MR_OP);
        uint32_t fields[OC_MAX_FIELDS] = {
            (uint32_t)microkit_mr_get(MK_MR_F0),
            (uint32_t)microkit_mr_get(MK_MR_F1),
            (uint32_t)microkit_mr_get(MK_MR_F2),
            (uint32_t)microkit_mr_get(MK_MR_F3),
        };
        uint32_t len = (uint32_t)microkit_mr_get(MK_MR_LEN);
        if (len > OC_MAX_PAYLOAD) {
            return status_reply(label, MK_ST_ERR, (uint32_t)OC_ERR_BADARG, 0, 0);
        }
        uint32_t rid = 0;
        oc_verdict v = policy_gate(OC_PD_APPD, OC_PD_VAULT, op, len, fields, &rid);
        if (v != OC_VERDICT_ALLOW) return status_reply(label, MK_ST_DENY, (uint32_t)v, 0, rid);
        return vault_forward(label, op, fields, len);
    }

    spoofed++;
    return status_reply(label, MK_ST_BAD, 0, 0, 0);
}

/* ---- notification-driven ring routing ----------------------------------- */

static void route_appd_up(void) {
    static oc_msg_hdr h;
    static uint8_t pay[OC_MAX_PAYLOAD];
    uint32_t len, rid = 0;
    while (oc_ring_pop(&r_appd->up, &h, pay, &len)) {
        if (h.op == OC_OP_LOG) { pay[len < OC_MAX_PAYLOAD ? len : OC_MAX_PAYLOAD - 1] = '\0'; oc_log_emit(pay); continue; }  /* serial relay */
        oc_verdict v = policy_gate(h.src, h.dst, h.op, len, h.fields, &rid);
        if (v != OC_VERDICT_ALLOW) { dropped++; continue; }
        oc_msg_hdr m = oc_msg_new(OC_PD_APPD, OC_PD_DATAPLANE, h.op, h.seq, len);
        memcpy(m.fields, h.fields, sizeof m.fields);
        if (!oc_ring_push(&r_dp->down, &m, pay)) { dropped++; continue; }
        to_dp++;
    }
    microkit_notify(MK_CH_DATAPLANE);
}

static void route_netin_up(void) {
    static oc_msg_hdr h;
    static uint8_t pay[OC_MAX_PAYLOAD];
    uint32_t len, rid = 0, pushed = 0;
    while (oc_ring_pop(&r_netin->up, &h, pay, &len)) {
        if (h.op == OC_OP_LOG) { pay[len < OC_MAX_PAYLOAD ? len : OC_MAX_PAYLOAD - 1] = '\0'; oc_log_emit(pay); continue; }  /* serial relay */
        oc_verdict v = policy_gate(h.src, h.dst, h.op, len, h.fields, &rid);
        if (v != OC_VERDICT_ALLOW) { dropped++; continue; }
        oc_msg_hdr m = oc_msg_new(OC_PD_NETIN, OC_PD_DATAPLANE, h.op, h.seq, len);
        memcpy(m.fields, h.fields, sizeof m.fields);
        if (!oc_ring_push(&r_dp->down, &m, pay)) { dropped++; continue; }
        to_dp++;
        pushed++;
    }
    if (pushed) microkit_notify(MK_CH_DATAPLANE);
}

static void route_dp_up(void) {
    static oc_msg_hdr h;
    static uint8_t pay[OC_MAX_PAYLOAD];
    uint32_t len, rid = 0;
    while (oc_ring_pop(&r_dp->up, &h, pay, &len)) {
        if (h.op == OC_OP_LOG) { pay[len < OC_MAX_PAYLOAD ? len : OC_MAX_PAYLOAD - 1] = '\0'; oc_log_emit(pay); continue; }  /* serial relay */
        uint32_t dst = (h.op == OC_OP_UDP_DELIVER) ? OC_PD_APPD : OC_PD_NETIN;
        oc_verdict v = policy_gate(h.src, dst, h.op, len, h.fields, &rid);
        if (v != OC_VERDICT_ALLOW) { dropped++; continue; }
        oc_msg_hdr m = oc_msg_new(h.src, dst, h.op, h.seq, len);
        memcpy(m.fields, h.fields, sizeof m.fields);
        if (dst == OC_PD_APPD) {
            if (oc_ring_push(&r_appd->down, &m, pay)) { to_appd++; microkit_notify(MK_CH_APPD); }
            else { dropped++; }
        } else {
            if (oc_ring_push(&r_netin->down, &m, pay)) { to_netin++; microkit_notify(MK_CH_NETIN); }
            else { dropped++; }
        }
    }
}

static void route_vault_up(void) {
    /* vault ops are synchronous ppcalls; the vault ring exists for future
     * async ops (e.g. scheduled rewrap). Drain defensively. */
    static oc_msg_hdr h;
    static uint8_t pay[OC_MAX_PAYLOAD];
    uint32_t len;
    while (oc_ring_pop(&r_vault->up, &h, pay, &len)) {
        if (h.op == OC_OP_LOG) { pay[len < OC_MAX_PAYLOAD ? len : OC_MAX_PAYLOAD - 1] = '\0'; oc_log_emit(pay); continue; }  /* serial relay */
        spoofed++;
    }
}

/* ---- timer tick (notification from the timer server PD) ----------------- */

static void timer_tick(void) {
    tmr_ticks++;

    /* refresh the policy clock through the server (which reads it from the
     * driver PD - the only CNTPCT reader in the policy path; oc_log
     * timestamps are the only other read, diagnostics only) */
    microkit_msginfo r = microkit_ppcall(MK_CH_TIMER,
                                         microkit_msginfo_new(MK_TLBL_GET_TIME, 0));
    tmr_now_ms = (uint32_t)microkit_mr_get(0);

    uint64_t sec = tmr_now_ms / 1000u;
    if (win_sec_last == (uint64_t)-1) win_sec_last = sec;
    if (sec != win_sec_last) {
        if (win_allow || win_rate)
            oc_log("broker", "window @%us closed (tick-driven): allow=%u rate_denied=%u",
                   (unsigned)win_sec_last, (unsigned)win_allow, (unsigned)win_rate);
        win_sec_last = sec;
        win_allow = win_rate = 0;
    }

    if (tmr_ticks <= 3 || tmr_ticks % 25 == 0)
        oc_log("broker", "timer tick #%u: policy clock=%ums",
               (unsigned)tmr_ticks, tmr_now_ms);
}

void notified(microkit_channel ch) {
    switch (ch) {
    case MK_CH_APPD:      route_appd_up(); break;
    case MK_CH_VAULT:     route_vault_up(); break;
    case MK_CH_NETIN:     route_netin_up(); break;
    case MK_CH_DATAPLANE: route_dp_up(); break;
    case MK_CH_TIMER:     timer_tick(); break;
    case MK_CH_SERIAL:
        /* the serial plane's consumer-signal back-notify (mk_serial flushes
         * the broker's own tx ring). SWALLOWED SILENTLY: logging it would
         * recurse (log -> serial flush -> notify ch6 -> log ...) - that
         * notify ping-pong livelocked the whole image once. */
        break;
    default:
        spoofed++;
        oc_log("broker", "notification on unknown channel %u", (unsigned)ch);
        break;
    }
}
