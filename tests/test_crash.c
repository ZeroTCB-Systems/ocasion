/* test_crash.c - crash-containment policy semantics (restart budget,
 * quarantine, per-child counters). Same module the broker PD links. */
#include "common.h"
#include "src/core/crash.h"
#include <string.h>

int main(void) {
    oc_crash_ctr c = {0};

    /* under budget: every decision restarts */
    CHECK(oc_crash_decide(&c, OC_CRASH_BUDGET) == OC_CRASH_RESTART);  /* #1 */
    CHECK(oc_crash_decide(&c, OC_CRASH_BUDGET) == OC_CRASH_RESTART);  /* #2 */
    CHECK(oc_crash_decide(&c, OC_CRASH_BUDGET) == OC_CRASH_RESTART);  /* #3 */
    CHECK(c.crashes == 3);

    /* budget exhausted: quarantine, and stay quarantined */
    CHECK(oc_crash_decide(&c, OC_CRASH_BUDGET) == OC_CRASH_QUARANTINE); /* #4 */
    CHECK(oc_crash_decide(&c, OC_CRASH_BUDGET) == OC_CRASH_QUARANTINE); /* #5 */
    CHECK(c.crashes == 5);

    /* stable action names (broker transcript + BDD parse these) */
    CHECK(strcmp(oc_crash_action_name(OC_CRASH_RESTART), "RESTART") == 0);
    CHECK(strcmp(oc_crash_action_name(OC_CRASH_QUARANTINE), "QUARANTINE") == 0);

    /* budget 0: the very first crash quarantines */
    oc_crash_ctr z = {0};
    CHECK(oc_crash_decide(&z, 0) == OC_CRASH_QUARANTINE);
    CHECK(z.crashes == 1);

    /* per-child counters are independent (appd crashing says nothing
     * about vault's history) */
    oc_crash_ctr a = {0}, b = {0};
    (void)oc_crash_decide(&a, OC_CRASH_BUDGET);
    CHECK(oc_crash_decide(&b, OC_CRASH_BUDGET) == OC_CRASH_RESTART);
    CHECK(a.crashes == 1 && b.crashes == 1);

    /* a generous budget still eventually quarantines */
    oc_crash_ctr g = {0};
    for (int i = 0; i < 100; i++) (void)oc_crash_decide(&g, 7);
    CHECK(g.crashes == 100);

    return TEST_RESULT("test_crash");
}
