/*
 * log_mk.c - Microkit backend for log.h (replaces src/core/log.c on target).
 *
 * oc_now_ms(): ARM generic timer (CNTVCT_EL0 / CNTFRQ_EL0) - real monotonic
 * milliseconds since boot on the target (qemu_virt_aarch64 exports the
 * virtual counter). This is what the policy engine's rate-limit windows use.
 *
 * oc_log(): bounded, single-call formatting into a stack buffer, printed via
 * oc_serial_puts() (sDDF serial plane: client tx ring -> serial_virt
 * -> uart_driver -> PL011; falls back to microkit_dbg_puts in the two
 * infrastructure PDs that are not serial clients). No heap, no stdio. Format subset is the
 * mk_libc.c mini-printf: %s %c %d %i %u %x %X %%.
 */
#include "src/core/log.h"
#include "mk_serial.h"
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stddef.h>
#include <string.h>

#ifdef oc_MICROKIT_SDK
#include <microkit.h>
#else
#include "../port/microkit/fake_microkit.h"
#endif

static uint64_t read_cntfrq(void) {
    uint64_t v;
    __asm__ volatile ("mrs %0, cntfrq_el0" : "=r"(v));
    return v;
}

static uint64_t read_cntvct(void) {
    uint64_t v;
    __asm__ volatile ("mrs %0, cntpct_el0" : "=r"(v));
    return v;
}

uint32_t oc_now_ms(void) {
    static uint64_t freq;
    if (!freq) {
        freq = read_cntfrq();
        if (!freq) freq = 1;    /* never divide by zero */
    }
    return (uint32_t)((read_cntvct() * 1000ULL) / freq);
}

/* decimal print of a uint32 into dst (bounded); helper for the prefix */
static size_t put_u32(char *dst, size_t cap, size_t off, uint32_t v) {
    char tmp[10];
    int i = 0;
    do { tmp[i++] = (char)('0' + v % 10u); v /= 10u; } while (v && i < (int)sizeof tmp);
    size_t o = off;
    while (i-- && o + 1 < cap) dst[o++] = tmp[i];
    return o;
}

static size_t put_str(char *dst, size_t cap, size_t off, const char *s) {
    size_t o = off;
    while (*s && o + 1 < cap) dst[o++] = *s++;
    return o;
}

void oc_log(const char *pd, const char *fmt, ...) {
    char buf[256];
    size_t o = 0;

    o = put_str(buf, sizeof buf, o, "[");
    o = put_u32(buf, sizeof buf, o, oc_now_ms());
    o = put_str(buf, sizeof buf, o, "ms][");
    o = put_str(buf, sizeof buf, o, pd);
    o = put_str(buf, sizeof buf, o, "] ");

    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(buf + o, sizeof buf - o, fmt, ap);
    va_end(ap);

    o += strnlen(buf + o, sizeof buf - o);
    if (o + 1 < sizeof buf) buf[o++] = '\n';
    buf[o] = '\0';

    oc_log_emit(buf);
}

/* oc_dbg_puts - raw debug-serial sink used by the freestanding libc hooks in
 * mk_libc.c (fprintf). This is the path liboqs' embedded fail-closed mode
 * would take if the vault ever called OQS_randombytes_system by mistake:
 * the message reaches the console, then the PD halts in exit(). */
void oc_dbg_puts(const char *s) {
    oc_log_emit(s);
}

void oc_hex1(char *dst, size_t dst_len, const uint8_t *buf, size_t n) {
    size_t o = 0;
    for (size_t i = 0; i < n && o + 3 < dst_len; i++) {
        static const char hex[] = "0123456789abcdef";
        dst[o++] = hex[buf[i] >> 4];
        dst[o++] = hex[buf[i] & 0xF];
        dst[o++] = ' ';
    }
    dst[o] = 0;
}
