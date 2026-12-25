/* log.c */
#include "log.h"
#include <stdio.h>
#include <stdarg.h>
#include <time.h>

static uint64_t g_t0_ns = 0;

uint32_t oc_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t ns = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
    if (!g_t0_ns) g_t0_ns = ns;
    return (uint32_t)((ns - g_t0_ns) / 1000000ull);
}

void oc_log(const char *pd, const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "[%9ums][%-9s] ", oc_now_ms(), pd);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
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
