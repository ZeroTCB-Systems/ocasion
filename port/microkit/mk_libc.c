/*
 * mk_libc.c - freestanding libc surface for the Ocasion Microkit PDs.
 *
 * The portable core modules (policy.c, dp.c, ring.c, vault_ops.c, ...) were
 * written no-malloc but call a small set of libc functions. On the Linux
 * prototype those come from glibc; on Microkit we link this single-file
 * freestanding implementation instead. No syscalls: every buffer is either
 * caller-provided and size-bounded, or served from a fixed static pool.
 *
 * Provided (only what the PD link set actually references):
 *   memcpy memmove mempcpy memset memcmp
 *   strlen strnlen strcmp strncmp strchr strstr
 *   vsnprintf snprintf (subset: %s %c %d %i %u %x %%)
 *   strtoul
 *   isspace isdigit
 *   exit abort fprintf stderr (fail-closed hooks; fprintf -> oc_dbg_puts)
 *   explicit_bzero strcasecmp
 *   malloc calloc realloc free aligned_alloc   [only in -DOC_MK_HEAP_ENABLE=1
 *     builds: a bounded, fail-closed static-pool allocator. Used solely by
 *     the vault PD so the cross-compiled liboqs (aarch64-none-elf) can make
 *     its one-shot allocations (OQS_KEM/OQS_SIG structs). liboqs 0.12.0's
 *     ML-KEM-768/ML-DSA-44 reference paths are stack-based: measured pool
 *     use is a few hundred bytes, no per-op allocation.]
 */
#include <stddef.h>
#include <stdarg.h>
#include <stdint.h>
#include <limits.h>
#include <string.h>

/* ---- memory ------------------------------------------------------------ */

void *memcpy(void *dst, const void *src, size_t n) {
    unsigned char *d = dst;
    const unsigned char *s = src;
    while (n--) *d++ = *s++;
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    unsigned char *d = dst;
    const unsigned char *s = src;
    if (d == s || n == 0) return dst;
    if (d < s) { while (n--) *d++ = *s++; }
    else { d += n; s += n; while (n--) *--d = *--s; }
    return dst;
}

void *mempcpy(void *dst, const void *src, size_t n) {
    memcpy(dst, src, n);
    return (unsigned char *)dst + n;
}

void *memset(void *dst, int c, size_t n) {
    unsigned char *d = dst;
    unsigned char v = (unsigned char)c;
    while (n--) *d++ = v;
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *x = a, *y = b;
    for (; n; n--, x++, y++) {
        if (*x != *y) return (int)*x - (int)*y;
    }
    return 0;
}

/* ---- strings ----------------------------------------------------------- */

size_t strlen(const char *s) {
    const char *p = s;
    while (*p) p++;
    return (size_t)(p - s);
}

size_t strnlen(const char *s, size_t max) {
    size_t n = 0;
    while (n < max && s[n]) n++;
    return n;
}

int strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

int strncmp(const char *a, const char *b, size_t n) {
    for (; n; n--, a++, b++) {
        if (*a != *b) return (int)(unsigned char)*a - (int)(unsigned char)*b;
        if (!*a) break;
    }
    return 0;
}

char *strchr(const char *s, int c) {
    char ch = (char)c;
    for (;; s++) {
        if (*s == ch) return (char *)s;
        if (!*s) return NULL;
    }
}

char *strstr(const char *hay, const char *needle) {
    if (!*needle) return (char *)hay;
    for (; *hay; hay++) {
        const char *h = hay, *nd = needle;
        while (*h && *nd && *h == *nd) { h++; nd++; }
        if (!*nd) return (char *)hay;
    }
    return NULL;
}

/* ---- number parsing ---------------------------------------------------- */

static int digit_val(int c, int base) {
    int v;
    if (c >= '0' && c <= '9')      v = c - '0';
    else if (c >= 'a' && c <= 'z') v = c - 'a' + 10;
    else if (c >= 'A' && c <= 'Z') v = c - 'A' + 10;
    else return -1;
    return (v < base) ? v : -1;
}

unsigned long strtoul(const char *nptr, char **endptr, int base) {
    const char *s = nptr;
    unsigned long acc = 0;
    int neg = 0, any = 0;

    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r' || *s == '\f' || *s == '\v') s++;
    if (*s == '+') s++;
    else if (*s == '-') { neg = 1; s++; }
    if ((base == 0 || base == 16) && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
        base = 16;
    }
    if (base == 0) base = (s[0] == '0') ? 8 : 10;

    for (;;) {
        int v = digit_val((unsigned char)*s, base);
        if (v < 0) break;
        unsigned long dig = (unsigned long)v;
        if (acc > (ULONG_MAX - dig) / (unsigned long)base) {
            acc = ULONG_MAX;                    /* clamp on overflow */
        } else {
            acc = acc * (unsigned long)base + dig;
        }
        any = 1;
        s++;
    }
    if (endptr) *endptr = (char *)(any ? s : nptr);
    return neg ? (unsigned long)(0UL - acc) : acc;
}

/* ---- ctype (only what policy.c uses) ----------------------------------- */

int isspace(int c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

int isdigit(int c) {
    return c >= '0' && c <= '9';
}

/* ---- printf subset (no width/precision/length modifiers) --------------- */

typedef struct {
    char *p;
    size_t left;   /* bytes still writable including the NUL slot */
} sbuf;

static void sb_putc(sbuf *b, char c) {
    if (b->left > 1) { *b->p++ = c; b->left--; }
}

static void sb_puts(sbuf *b, const char *s) {
    while (*s) sb_putc(b, *s++);
}

static void sb_putu(sbuf *b, unsigned long v, unsigned base, int upper) {
    char tmp[24];
    const char *hex = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    int i = 0;
    do {
        unsigned d = (unsigned)(v % base);
        tmp[i++] = (base == 16) ? hex[d] : (char)('0' + d);
        v /= base;
    } while (v && i < (int)sizeof tmp);
    while (i--) sb_putc(b, tmp[i]);
}

static void sb_puti(sbuf *b, long v) {
    unsigned long u;
    if (v < 0) { sb_putc(b, '-'); u = (unsigned long)(-(v + 1)) + 1UL; }
    else u = (unsigned long)v;
    sb_putu(b, u, 10, 0);
}

static void mini_vsnprintf(char *dst, size_t cap, const char *fmt, va_list ap) {
    sbuf b = { dst, cap };
    for (; *fmt; fmt++) {
        if (*fmt != '%') { sb_putc(&b, *fmt); continue; }
        fmt++;
        if (*fmt == '%') { sb_putc(&b, '%'); continue; }
        if (*fmt == 's') { const char *s = va_arg(ap, const char *); sb_puts(&b, s ? s : "(null)"); continue; }
        if (*fmt == 'c') { sb_putc(&b, (char)va_arg(ap, int)); continue; }
        if (*fmt == 'd' || *fmt == 'i') { sb_puti(&b, va_arg(ap, int)); continue; }
        if (*fmt == 'u') { sb_putu(&b, va_arg(ap, unsigned int), 10, 0); continue; }
        if (*fmt == 'x') { sb_putu(&b, va_arg(ap, unsigned int), 16, 0); continue; }
        if (*fmt == 'X') { sb_putu(&b, va_arg(ap, unsigned int), 16, 1); continue; }
        /* unsupported specifier: emit it verbatim so bugs are visible */
        sb_putc(&b, '%');
        if (!*fmt) break;
        sb_putc(&b, *fmt);
    }
    if (cap) *b.p = '\0';
}

int vsnprintf(char *dst, size_t cap, const char *fmt, va_list ap) {
    mini_vsnprintf(dst, cap, fmt, ap);
    return (int)((cap) ? strnlen(dst, cap - 1) : 0);
}

int snprintf(char *dst, size_t cap, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(dst, cap, fmt, ap);
    va_end(ap);
    return r;
}

/* ---- fail-closed hooks used by liboqs (embedded build) ------------------
 * liboqs' OQS_EMBEDDED_BUILD references fprintf(stderr, ...) + exit() in the
 * system-RNG path that must never run (we install
 * OQS_randombytes_custom_algorithm at vault init). The symbols still have to
 * resolve at PD link time, so they live here: fprintf routes to the PD's
 * debug sink (oc_dbg_puts, defined in log_mk.c), exit/abort halt the PD.  */
#include <stdio.h>
#include <stdlib.h>

/* newlib's stdio.h defines stdin/stdout/stderr as _reent macros; the PDs
 * only need a plain FILE* object (liboqs' fail-closed path uses stderr). */
#undef stdin
#undef stdout
#undef stderr

static char oc_stderr_obj;
FILE *stderr = (FILE *)&oc_stderr_obj;

void oc_dbg_puts(const char *s);    /* strong impl in log_mk.c */

int fprintf(FILE *f, const char *fmt, ...) {
    (void)f;
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    oc_dbg_puts(buf);
    return 0;
}

void exit(int status) {
    (void)status;
    for (;;) __asm__ volatile ("wfe");
}

void abort(void) {
    oc_dbg_puts("abort() called - halting PD\n");
    for (;;) __asm__ volatile ("wfe");
}

/* assert.h spelling by libc family: glibc/buildroot -> __assert_fail,
 * newlib (bare-metal arm-gnu toolchain) -> __assert_func. All spellings
 * are provided so the PD halts fail-closed whichever the flags pick. */
void _assert_fail(const char *expr, const char *file, unsigned line, const char *func) {
    __assert_fail(expr, file, line, func);
}

void __assert_func(const char *file, int line, const char *func, const char *expr) {
    oc_dbg_puts("assert(");
    oc_dbg_puts(expr ? expr : "?");
    oc_dbg_puts(") failed - halting PD\n");
    (void)file; (void)line; (void)func;
    for (;;) __asm__ volatile ("wfe");
}

void __assert_fail(const char *expr, const char *file, unsigned line, const char *func) {
    oc_dbg_puts("assert(");
    oc_dbg_puts(expr);
    oc_dbg_puts(") failed - halting PD\n");
    (void)file; (void)line; (void)func;
    for (;;) __asm__ volatile ("wfe");
}

void explicit_bzero(void *s, size_t n) {
    memset(s, 0, n);
    __asm__ volatile ("" ::: "memory");
}

int strcasecmp(const char *a, const char *b) {
    while (*a && *b) {
        unsigned char ca = (unsigned char)*a, cb = (unsigned char)*b;
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb) return (int)ca - (int)cb;
        a++; b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

#if defined(OC_MK_HEAP_ENABLE)

/* ---- bounded heap for liboqs (vault PD only) ----------------------------
 * A fixed-size static pool with an address-ordered first-fit free list and
 * neighbor coalescing. Contract:
 *   - the pool never grows: allocation failure returns NULL (fail-closed),
 *     the caller aborts the operation, the PD keeps serving;
 *   - no allocation escapes the PD's bss (auditable in the ELF);
 *   - aligned_alloc with alignment <= pool alignment returns a free()-safe
 *     pointer directly; larger alignments embed a tagged back-offset so
 *     free() can recover the block header (tag bit 0, payload offsets are
 *     always even because blocks are 16-aligned). */

#define OC_HEAP_SIZE (64u * 1024u)
#define OC_HEAP_ALIGN_MIN 16u

typedef struct blk {
    size_t size;        /* used block: payload size. free block: total size. */
    struct blk *next;   /* used block: NULL (free() relies on this). */
} blk;

static _Alignas(64) unsigned char oc_heap[OC_HEAP_SIZE];
static blk *oc_free_list;                 /* address-ordered */
static size_t oc_used, oc_used_max;       /* honesty-ledger counters */

static int oc_heap_ready;

static void heap_init(void) {
    blk *b = (blk *)oc_heap;
    b->size = OC_HEAP_SIZE;
    b->next = NULL;
    oc_free_list = b;
    oc_heap_ready = 1;
}

void *malloc(size_t n) {
    if (!oc_heap_ready) heap_init();
    if (n == 0) n = 1;
    size_t need = ((n + 15u) & ~(size_t)15u) + sizeof(blk);
    blk **pp = &oc_free_list;
    for (blk *b = oc_free_list; b; pp = &b->next, b = b->next) {
        if (b->size < need) continue;
        size_t rem = b->size - need;
        if (rem >= sizeof(blk) + OC_HEAP_ALIGN_MIN) {
            blk *nb = (blk *)((unsigned char *)b + need);
            nb->size = rem;
            nb->next = b->next;
            *pp = nb;
        } else {
            need = b->size;             /* consume the whole block */
            *pp = b->next;
        }
        b->size = need - sizeof(blk);
        b->next = NULL;
        oc_used += need;
        if (oc_used > oc_used_max) oc_used_max = oc_used;
        return (unsigned char *)b + sizeof(blk);
    }
    return NULL;                        /* pool exhausted: fail-closed */
}

void free(void *p) {
    if (!p) return;
    uintptr_t u = (uintptr_t)p;
    size_t marker = ((size_t *)u)[-1];
    if (marker & 1u) {                  /* aligned_alloc back-offset tag */
        u -= (marker >> 1);
    }
    blk *b = (blk *)(u - sizeof(blk));
    size_t total = ((b->size + 15u) & ~(size_t)15u) + sizeof(blk);
    b->size = total;
    if (total > oc_used) oc_used = 0;   /* never underflow */
    else oc_used -= total;

    blk **pp = &oc_free_list;
    while (*pp && *pp < b) pp = &(*pp)->next;
    b->next = *pp;
    *pp = b;
    blk *nx = b->next;
    if (nx && (unsigned char *)b + b->size == (unsigned char *)nx) {
        b->size += nx->size;
        b->next = nx->next;
    }
    for (blk *pv = oc_free_list; pv && pv->next; pv = pv->next) {
        if (pv->next == b &&
            (unsigned char *)pv + pv->size == (unsigned char *)b) {
            pv->size += b->size;
            pv->next = b->next;
            break;
        }
    }
}

void *calloc(size_t nmemb, size_t size) {
    size_t total = nmemb * size;
    if (size && total / size != nmemb) return NULL;   /* overflow */
    void *p = malloc(total);
    if (p) memset(p, 0, total);
    return p;
}

void *realloc(void *p, size_t n) {
    if (!p) return malloc(n);
    if (n == 0) { free(p); return NULL; }
    uintptr_t u = (uintptr_t)p;
    size_t marker = ((size_t *)u)[-1];
    if (marker & 1u) u -= (marker >> 1);
    blk *b = (blk *)(u - sizeof(blk));
    size_t have = b->size;
    if (((have + 15u) & ~(size_t)15u) >= ((n + 15u) & ~(size_t)15u)) {
        return p;                        /* current block still fits */
    }
    void *np = malloc(n);
    if (!np) return NULL;
    memcpy(np, p, have);
    free(p);
    return np;
}

void *aligned_alloc(size_t align, size_t size) {
    if (align < OC_HEAP_ALIGN_MIN) align = OC_HEAP_ALIGN_MIN;
    if (size == 0 || (align & (align - 1u))) return NULL;
    unsigned char *p = malloc(size + align);
    if (!p) return NULL;
    uintptr_t a = ((uintptr_t)p + (align - 1u)) & ~(uintptr_t)(align - 1u);
    if (a == (uintptr_t)p) return p;    /* already aligned: free()-safe */
    size_t back = (size_t)(a - (uintptr_t)p);   /* multiple of 16 */
    ((size_t *)a)[-1] = (back << 1) | 1u;
    return (void *)a;
}

size_t mk_heap_used(void)     { return oc_used; }
size_t mk_heap_used_max(void) { return oc_used_max; }
size_t mk_heap_size(void)     { return OC_HEAP_SIZE; }

#endif /* OC_MK_HEAP_ENABLE */
