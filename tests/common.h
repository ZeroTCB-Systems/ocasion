/* common.h - tiny test helpers */
#ifndef OC_TEST_COMMON_H
#define OC_TEST_COMMON_H

#include <stdio.h>

static int t_fails, t_checks;
#define CHECK(cond) do { \
    t_checks++; \
    if (!(cond)) { t_fails++; \
        fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } \
} while (0)

#define TEST_RESULT(name) \
    (printf("%s: %s (%d checks, %d failures)\n", (name), \
            t_fails ? "FAILED" : "PASS", t_checks, t_fails), t_fails ? 1 : 0)

#endif /* OC_TEST_COMMON_H */
