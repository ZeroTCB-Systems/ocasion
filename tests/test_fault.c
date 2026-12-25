/* test_fault.c - deterministic fault injection semantics */
#include "common.h"
#include "src/core/fault.h"
#include <string.h>
#include <stdlib.h>

int main(void) {
    oc_fault_configure("f_once=once;f_always=always;f_full=1.0;f_none=0.0");

    CHECK(oc_fault("f_once") == true);    /* first hit fires */
    CHECK(oc_fault("f_once") == false);   /* consumed */
    CHECK(oc_fault("f_once") == false);
    CHECK(oc_fault("f_always") == true);
    CHECK(oc_fault("f_always") == true);
    CHECK(oc_fault("f_full") == true);
    CHECK(oc_fault("f_none") == false);
    CHECK(oc_fault("unknown_point") == false);   /* unconfigured: no fault */

    CHECK(oc_fault_hits() >= 4);

    /* reconfigure resets */
    oc_fault_configure("f_once=once");
    CHECK(oc_fault("f_once") == true);
    CHECK(oc_fault("f_once") == false);

    /* NULL spec -> read env (empty env: no faults) */
    setenv("OCASION_FAULT", "", 1);
    oc_fault_configure(NULL);
    CHECK(oc_fault("f_once") == false);

    return TEST_RESULT("test_fault");
}
