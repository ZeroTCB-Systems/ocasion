/* log.h - timestamped logging helpers (setup + steady state, printf-based) */
#ifndef OC_LOG_H
#define OC_LOG_H

#include <stdint.h>
#include <stddef.h>

/* milliseconds since process start (monotonic) */
uint32_t oc_now_ms(void);

/* printf-style log with [pd] prefix and ms timestamp */
void oc_log(const char *pd, const char *fmt, ...);

/* hexdump one line of a buffer into dst (dst_len bytes) */
void oc_hex1(char *dst, size_t dst_len, const uint8_t *buf, size_t n);

#endif /* OC_LOG_H */
