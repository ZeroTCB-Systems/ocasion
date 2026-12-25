/*
 * policy.h - rule language v2 compiler + enforcement engine.
 *
 * Deny-by-default. Rules are compiled to loop-free OVM bytecode.
 * First matching rule wins; no match => OC_VERDICT_NO_POLICY (deny).
 * Compilation is all-or-nothing: one bad rule refuses the whole ruleset
 * (fail-closed at boot).
 */
#ifndef OC_POLICY_H
#define OC_POLICY_H

#include "ovm.h"

#define OC_POLICY_MAGIC   0x504F4C31u  /* "POL1" */
#define OC_POLICY_VERSION 2u
#define OC_POLICY_MAX_RULES 64
#define OC_RULE_NOTE_MAX  48

typedef struct oc_rule {
    uint32_t rule_id;
    uint32_t verdict;         /* OC_VERDICT_ALLOW / OC_VERDICT_DENY */
    uint32_t audit;           /* 1 => emit audit record on match    */
    uint32_t rate_num;        /* msgs per 1s window, 0 = unlimited  */
    uint32_t rate_period_s;   /* fixed 1                            */
    char     note[OC_RULE_NOTE_MAX];
    oc_ovm_ins prog[OC_OVM_MAX_INS];
    uint32_t prog_len;
    /* rate-limit state (private to the enforcing monitor) */
    uint32_t win_start_ms;
    uint32_t win_count;
} oc_rule;

typedef struct oc_policy_set {
    uint32_t magic;
    uint32_t version;
    uint32_t n_rules;
    oc_rule  rules[OC_POLICY_MAX_RULES];
} oc_policy_set;

/* enforcement instance (monitor TCB; owns rate-limit state + counters) */
typedef struct oc_policy_enf {
    oc_policy_set set;
    uint64_t stat_allow, stat_deny, stat_rate, stat_nopolicy;
} oc_policy_enf;

/* compile rule text; 0 on success, -1 on error with err[] filled */
int oc_op_parse(const char *s, uint32_t *out);
int  oc_policy_compile_text(const char *text, oc_policy_set *out,
                            char *err, size_t errlen);
int  oc_policy_validate(const oc_policy_set *set);   /* full re-validation */

void oc_policy_enf_init(oc_policy_enf *e, const oc_policy_set *src);

/* fields: 4 op-specific u32s (UDP: f0=srcport f1=dstport).
 * *rule_id set when a rule matched. Thread-unsafe by design (monitor loop). */
oc_verdict oc_policy_check(oc_policy_enf *e, uint32_t src, uint32_t dst,
                           uint32_t op, uint32_t len, const uint32_t fields[OC_MAX_FIELDS],
                           uint32_t *rule_id);

/* Time source for rate-limit windows. Default (NULL) is oc_now_ms() — the
 * host/Linux behavior. A Microkit monitor injects a tick-driven clock here:
 * the broker PD feeds oc_now_ms()-equivalent milliseconds obtained from the
 * sDDF-style timer server (timer_driver PD + notification ticks), so no PD
 * reads the hardware counter directly for policy decisions. */
typedef uint32_t (*oc_policy_clock_fn)(void);
void oc_policy_set_clock(oc_policy_clock_fn fn);

/* audit record layout carried in AUDIT messages / written to audit.log */
typedef struct oc_audit_rec {
    uint32_t src, dst, op, len, verdict, rule_id, seq, ts_ms;
} oc_audit_rec;

#endif /* OC_POLICY_H */
