/* policy.c - rule language v2: parser, OVM compiler, enforcement engine */
#include "policy.h"
#include "log.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Portable whitespace test: avoids libc ctype tables so the same source
 * compiles freestanding on the Microkit PDs (newlib expands isspace() to
 * a _ctype_ table lookup that would drag a table into the image).
 * Same result as glibc isspace on the ASCII range the parser cares about. */
static inline int oc_isspace(int c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

int oc_pd_parse(const char *name, uint32_t *out) {
    static const struct { const char *n; uint32_t id; } tab[] = {
        {"monitor", OC_PD_MONITOR}, {"policy", OC_PD_POLICY},
        {"vault", OC_PD_VAULT}, {"netin", OC_PD_NETIN},
        {"dataplane", OC_PD_DATAPLANE}, {"appd", OC_PD_APPD},
    };
    if (strcmp(name, "*") == 0) { *out = OC_PD_WILD; return 0; }
    for (unsigned i = 0; i < sizeof(tab)/sizeof(tab[0]); i++)
        if (strcmp(name, tab[i].n) == 0) { *out = tab[i].id; return 0; }
    return -1;
}

const char *oc_op_name(uint32_t op) {
    switch ((oc_op)op) {
    case OC_OP_PING:         return "PING";
    case OC_OP_POLICY_LOAD:  return "POLICY_LOAD";
    case OC_OP_POLICY_QUERY: return "POLICY_QUERY";
    case OC_OP_AUDIT:        return "AUDIT";
    case OC_OP_DONE:         return "DONE";
    case OC_OP_PK_GET:       return "PK_GET";
    case OC_OP_KEM_ENCAP:    return "KEM_ENCAP";
    case OC_OP_KEM_DECAPS:   return "KEM_DECAPS";
    case OC_OP_SEAL:         return "SEAL";
    case OC_OP_OPEN:         return "OPEN";
    case OC_OP_SIGN:         return "SIGN";
    case OC_OP_VERIFY:       return "VERIFY";
    case OC_OP_FRAME_IN:     return "FRAME_IN";
    case OC_OP_FRAME_OUT:    return "FRAME_OUT";
    case OC_OP_UDP_DELIVER:  return "UDP_DELIVER";
    case OC_OP_UDP_SEND:     return "UDP_SEND";
    case OC_OP_ECHO_REQ:     return "ECHO_REQ";
    case OC_OP_ECHO_RSP:     return "ECHO_RSP";
    case OC_OP_STATS:        return "STATS";
    case OC_OP_SHUTDOWN:     return "SHUTDOWN";
    default:                 return "?";
    }
}

int oc_op_parse(const char *s, uint32_t *out) {
    for (uint32_t v = 1; v <= 50; v++) {
        const char *n = oc_op_name(v);
        if (n[0] != '?' && strcmp(n, s) == 0) { *out = v; return 0; }
    }
    return -1;
}

/* portable strtok_r (no POSIX dependency; saveptr-carried, single-threaded) */
static char *oc_strtok_r(char *s, const char *delim, char **saveptr) {
    char *start = s ? s : *saveptr;
    while (*start && strchr(delim, *start)) start++;
    if (!*start) { *saveptr = start; return NULL; }
    char *tok = start;
    char *end = start;
    while (*end && !strchr(delim, *end)) end++;
    if (*end) { *end = 0; *saveptr = end + 1; }
    else *saveptr = end;
    return tok;
}

/* ---- compiler context -------------------------------------------------- */
typedef struct {
    oc_rule *r;
    char *err; size_t errlen;
    int lineno;
    uint32_t patches[OC_OVM_MAX_INS]; /* JMPF indices to patch with fail_at */
    uint32_t npatch;
} ctx_t;

static void errf(ctx_t *c, const char *fmt, ...) {
    if (!c->err) return;
    va_list ap; va_start(ap, fmt);
    char tmp[192];
    vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    snprintf(c->err, c->errlen, "line %d: %s", c->lineno, tmp);
}

static int emit(ctx_t *c, uint8_t op, uint8_t a, uint32_t imm) {
    if (c->r->prog_len >= OC_OVM_MAX_INS) { errf(c, "rule program too long"); return -1; }
    oc_ovm_ins *i = &c->r->prog[c->r->prog_len++];
    i->op = op; i->a = a; i->b = 0; i->imm = imm;
    return 0;
}

/* JMPF whose target is patched to the rule's FAIL label at the end */
static int emit_jmpf(ctx_t *c) {
    if (c->npatch >= OC_OVM_MAX_INS) { errf(c, "too many predicates"); return -1; }
    uint32_t idx = c->r->prog_len;
    if (emit(c, OCVM_JMPF, 0, 0)) return -1;
    c->patches[c->npatch++] = idx;
    return 0;
}

/* pred: PUSH_FIELD fld, PUSH_IMM v, CMP, JMPF-fail */
static int emit_cmp_jmpf(ctx_t *c, uint8_t fld, uint8_t cmp, uint32_t v) {
    if (emit(c, OCVM_PUSH_FIELD, fld, 0)) return -1;
    if (emit(c, OCVM_PUSH_IMM, 0, v)) return -1;
    if (emit(c, cmp, 0, 0)) return -1;
    return emit_jmpf(c);
}

static int parse_op_list(ctx_t *c, char *toks) {
    uint32_t vals[8]; int n = 0;
    char *save = NULL;
    for (char *t = oc_strtok_r(toks, ",", &save); t; t = oc_strtok_r(NULL, ",", &save)) {
        if (n >= 8) { errf(c, "too many ops in list (max 8)"); return -1; }
        if (oc_op_parse(t, &vals[n])) { errf(c, "unknown op '%s'", t); return -1; }
        n++;
    }
    if (n == 0) { errf(c, "empty op list"); return -1; }
    for (int i = 0; i < n; i++) {
        if (emit(c, OCVM_PUSH_FIELD, OC_FLD_OP, 0)) return -1;
        if (emit(c, OCVM_PUSH_IMM, 0, vals[i])) return -1;
        if (emit(c, OCVM_EQ, 0, 0)) return -1;
        if (i > 0 && emit(c, OCVM_OR, 0, 0)) return -1;
    }
    return emit_jmpf(c);
}

static int parse_len(ctx_t *c, char *spec) {
    if (spec[0] == '<' && spec[1] == '=') {
        uint32_t n = (uint32_t)strtoul(spec + 2, NULL, 10);
        return emit_cmp_jmpf(c, OC_FLD_LEN, OCVM_LE, n);
    }
    if (spec[0] == '>' && spec[1] == '=') {
        uint32_t n = (uint32_t)strtoul(spec + 2, NULL, 10);
        return emit_cmp_jmpf(c, OC_FLD_LEN, OCVM_GE, n);
    }
    char *dots = strstr(spec, "..");
    if (dots) {
        *dots = 0;
        uint32_t lo = (uint32_t)strtoul(spec, NULL, 10);
        uint32_t hi = (uint32_t)strtoul(dots + 2, NULL, 10);
        if (lo > hi) { errf(c, "len range lo>hi"); return -1; }
        if (emit_cmp_jmpf(c, OC_FLD_LEN, OCVM_GE, lo)) return -1;
        return emit_cmp_jmpf(c, OC_FLD_LEN, OCVM_LE, hi);
    }
    errf(c, "bad len spec '%s' (want <=N, >=N or N..M)", spec);
    return -1;
}

#define OC_RULES_TEXT_MAX 16384

int oc_policy_compile_text(const char *text, oc_policy_set *out,
                           char *err, size_t errlen) {
    memset(out, 0, sizeof(*out));
    out->magic = OC_POLICY_MAGIC;
    out->version = OC_POLICY_VERSION;
    if (err && errlen) err[0] = 0;
    if (!text) return -1;

    /* bounded static working copy: no malloc (setup-time, single-threaded) */
    static char sbuf[OC_RULES_TEXT_MAX];
    size_t tlen = strlen(text);
    if (tlen >= OC_RULES_TEXT_MAX) {
        if (err && errlen) snprintf(err, errlen, "rules text too long (max %d)", OC_RULES_TEXT_MAX);
        return -1;
    }
    memcpy(sbuf, text, tlen + 1);
    char *buf = sbuf;

    ctx_t c; memset(&c, 0, sizeof c);
    c.err = err; c.errlen = errlen;
    int rc = -1;
    uint32_t rule_idx = 0;
    char *save_line = NULL;

    for (char *line = oc_strtok_r(buf, "\n", &save_line); line;
         line = oc_strtok_r(NULL, "\n", &save_line)) {
        c.lineno++;

        char *hash = strchr(line, '#');
        if (hash) *hash = 0;
        while (oc_isspace((unsigned char)*line)) line++;
        char *end = line + strlen(line);
        while (end > line && oc_isspace((unsigned char)end[-1])) end[-1] = 0;
        if (!*line) continue;

        if (rule_idx >= OC_POLICY_MAX_RULES) {
            errf(&c, "too many rules (max %u)", (unsigned)OC_POLICY_MAX_RULES);
            goto out;
        }
        oc_rule *r = &out->rules[rule_idx];
        memset(r, 0, sizeof(oc_rule));
        r->rule_id = rule_idx + 1;
        c.r = r;
        c.npatch = 0;

        char *save = NULL;
        char *v = oc_strtok_r(line, " \t", &save);
        if (!v) continue;
        if (strcmp(v, "allow") == 0)      r->verdict = OC_VERDICT_ALLOW;
        else if (strcmp(v, "deny") == 0)  r->verdict = OC_VERDICT_DENY;
        else if (strcmp(v, "audit") == 0) { r->verdict = OC_VERDICT_ALLOW; r->audit = 1; }
        else { errf(&c, "bad verdict '%s' (want allow|deny|audit)", v); goto out; }

        char *kw = oc_strtok_r(NULL, " \t", &save);
        char *who = kw ? oc_strtok_r(NULL, " \t", &save) : NULL;
        if (!kw || !who || strcmp(kw, "src")) { errf(&c, "expected 'src <pd|*>'"); goto out; }
        uint32_t srcv, dstv;
        if (oc_pd_parse(who, &srcv)) { errf(&c, "unknown src pd '%s'", who); goto out; }

        kw = oc_strtok_r(NULL, " \t", &save);
        who = kw ? oc_strtok_r(NULL, " \t", &save) : NULL;
        if (!kw || !who || strcmp(kw, "dst")) { errf(&c, "expected 'dst <pd|*>'"); goto out; }
        if (oc_pd_parse(who, &dstv)) { errf(&c, "unknown dst pd '%s'", who); goto out; }

        kw = oc_strtok_r(NULL, " \t", &save);
        char *oplist = kw ? oc_strtok_r(NULL, " \t", &save) : NULL;
        if (!kw || !oplist || strcmp(kw, "op")) { errf(&c, "expected 'op <list|*>'"); goto out; }

        if (srcv != OC_PD_WILD && emit_cmp_jmpf(&c, OC_FLD_SRC, OCVM_EQ, srcv)) goto out;
        if (dstv != OC_PD_WILD && emit_cmp_jmpf(&c, OC_FLD_DST, OCVM_EQ, dstv)) goto out;
        if (strcmp(oplist, "*") != 0) {
            char opsbuf[128];
            snprintf(opsbuf, sizeof opsbuf, "%s", oplist);
            if (parse_op_list(&c, opsbuf)) goto out;
        }

        /* optional clauses */
        for (;;) {
            char *cl = oc_strtok_r(NULL, " \t", &save);
            if (!cl) break;
            if (strcmp(cl, "note") == 0) {
                char *rest = save;
                while (rest && oc_isspace((unsigned char)*rest)) rest++;
                if (!rest || !*rest) { errf(&c, "note missing text"); goto out; }
                if (rest[0] == '"') {
                    char *close = strchr(rest + 1, '"');
                    if (!close) { errf(&c, "note missing closing quote"); goto out; }
                    *close = 0;
                    snprintf(r->note, OC_RULE_NOTE_MAX, "%s", rest + 1);
                    save = close + 1;
                } else {
                    snprintf(r->note, OC_RULE_NOTE_MAX, "%s", rest);
                    save = rest + strlen(rest);
                }
                continue;
            }
            char *val = oc_strtok_r(NULL, " \t", &save);
            if (!val) { errf(&c, "clause '%s' missing value", cl); goto out; }
            if (strcmp(cl, "len") == 0) {
                if (parse_len(&c, val)) goto out;
            } else if (strcmp(cl, "srcport") == 0) {
                if (emit_cmp_jmpf(&c, OC_FLD_F0, OCVM_EQ, (uint32_t)strtoul(val, NULL, 10))) goto out;
            } else if (strcmp(cl, "dstport") == 0) {
                if (emit_cmp_jmpf(&c, OC_FLD_F1, OCVM_EQ, (uint32_t)strtoul(val, NULL, 10))) goto out;
            } else if (cl[0] == 'f' && cl[1] >= '0' && cl[1] <= '3' && !cl[2]) {
                uint8_t fld = (uint8_t)(OC_FLD_F0 + (cl[1] - '0'));
                if (strcmp(val, "==") == 0) {
                    val = oc_strtok_r(NULL, " \t", &save);
                    if (!val) { errf(&c, "f%c== missing value", cl[1]); goto out; }
                    if (emit_cmp_jmpf(&c, fld, OCVM_EQ, (uint32_t)strtoul(val, NULL, 10))) goto out;
                } else if (strcmp(val, "in") == 0) {
                    val = oc_strtok_r(NULL, " \t", &save);
                    if (!val) { errf(&c, "f%c in missing list", cl[1]); goto out; }
                    char lst[128]; snprintf(lst, sizeof lst, "%s", val);
                    uint32_t vals[8]; int nv = 0;
                    char *sv = NULL;
                    for (char *t = oc_strtok_r(lst, ",", &sv); t; t = oc_strtok_r(NULL, ",", &sv)) {
                        if (nv >= 8) { errf(&c, "too many in-list values"); goto out; }
                        vals[nv++] = (uint32_t)strtoul(t, NULL, 10);
                    }
                    if (nv == 0) { errf(&c, "empty in-list"); goto out; }
                    for (int i = 0; i < nv; i++) {
                        if (emit(&c, OCVM_PUSH_FIELD, fld, 0)) goto out;
                        if (emit(&c, OCVM_PUSH_IMM, 0, vals[i])) goto out;
                        if (emit(&c, OCVM_EQ, 0, 0)) goto out;
                        if (i > 0 && emit(&c, OCVM_OR, 0, 0)) goto out;
                    }
                    if (emit_jmpf(&c)) goto out;
                } else { errf(&c, "f%c expects == or in", cl[1]); goto out; }
            } else if (strcmp(cl, "rate") == 0) {
                char *slash = strchr(val, '/');
                if (!slash || strcmp(slash, "/s") != 0) { errf(&c, "rate wants N/s"); goto out; }
                *slash = 0;
                r->rate_num = (uint32_t)strtoul(val, NULL, 10);
                r->rate_period_s = 1;
                if (r->rate_num == 0) { errf(&c, "rate must be >= 1/s"); goto out; }
            } else {
                errf(&c, "unknown clause '%s'", cl);
                goto out;
            }
        }

        /* epilogue + patch all forward jumps to the FAIL label */
        uint32_t fail_at = r->prog_len + 2;   /* TRUE,HALT, then FALSE at +2 */
        if (emit(&c, OCVM_TRUE, 0, 0)) goto out;
        if (emit(&c, OCVM_HALT, 0, 0)) goto out;
        if (emit(&c, OCVM_FALSE, 0, 0)) goto out;
        if (emit(&c, OCVM_HALT, 0, 0)) goto out;
        for (uint32_t i = 0; i < c.npatch; i++)
            r->prog[c.patches[i]].imm = fail_at;

        if (oc_ovm_validate(r->prog, r->prog_len)) {
            errf(&c, "internal: compiled program failed validation");
            goto out;
        }
        rule_idx++;
    }

    if (rule_idx == 0) { snprintf(err, errlen, "no rules found"); goto out; }
    out->n_rules = rule_idx;
    rc = 0;
out:
    return rc;
}

int oc_policy_validate(const oc_policy_set *set) {
    if (!set || set->magic != OC_POLICY_MAGIC || set->version != OC_POLICY_VERSION) return -1;
    if (set->n_rules == 0 || set->n_rules > OC_POLICY_MAX_RULES) return -1;
    for (uint32_t i = 0; i < set->n_rules; i++) {
        const oc_rule *r = &set->rules[i];
        if (r->rule_id != i + 1) return -1;
        if (r->verdict != OC_VERDICT_ALLOW && r->verdict != OC_VERDICT_DENY) return -1;
        if (oc_ovm_validate(r->prog, r->prog_len)) return -1;
    }
    return 0;
}

void oc_policy_enf_init(oc_policy_enf *e, const oc_policy_set *src) {
    memset(e, 0, sizeof(*e));
    if (src) e->set = *src;
}

/* rate-window clock: injectable so a monitor can drive windows from timer
 * ticks (Microkit) instead of direct hardware-counter reads; NULL keeps the
 * host default oc_now_ms(). */
static oc_policy_clock_fn oc_policy_clock;
void oc_policy_set_clock(oc_policy_clock_fn fn) { oc_policy_clock = fn; }
static uint32_t oc_policy_now_ms(void) {
    return oc_policy_clock ? oc_policy_clock() : oc_now_ms();
}

oc_verdict oc_policy_check(oc_policy_enf *e, uint32_t src, uint32_t dst,
                           uint32_t op, uint32_t len, const uint32_t fields[OC_MAX_FIELDS],
                           uint32_t *rule_id) {
    uint32_t f[OC_OVM_NFIELDS] = { src, dst, op, len,
                                   fields ? fields[0] : 0, fields ? fields[1] : 0,
                                   fields ? fields[2] : 0, fields ? fields[3] : 0 };
    if (rule_id) *rule_id = 0;
    if (!e || oc_policy_validate(&e->set)) {
        e->stat_nopolicy++;
        return OC_VERDICT_NO_ENGINE;   /* fail-closed */
    }
    for (uint32_t i = 0; i < e->set.n_rules; i++) {
        oc_rule *r = &e->set.rules[i];
        uint8_t match = 0;
        if (oc_ovm_run(r->prog, r->prog_len, f, &match)) continue; /* fault => non-match */
        if (!match) continue;
        if (rule_id) *rule_id = r->rule_id;
        if (r->rate_num) {
            uint32_t win = oc_policy_now_ms() / 1000u;
            if (r->win_start_ms != win) { r->win_start_ms = win; r->win_count = 0; }
            r->win_count++;
            if (r->win_count > r->rate_num) { e->stat_rate++; return OC_VERDICT_DENY_RATE; }
        }
        if (r->verdict == OC_VERDICT_ALLOW) e->stat_allow++;
        else e->stat_deny++;
        return (oc_verdict)r->verdict;
    }
    e->stat_nopolicy++;
    return OC_VERDICT_NO_POLICY;
}
