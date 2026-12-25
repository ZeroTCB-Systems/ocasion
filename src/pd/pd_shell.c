/*
 * pd_shell.c - process entry point for a single PD.
 * One binary per role: oc-policy, oc-vault, oc-netin, oc-dataplane, oc-appd.
 * Built as: pd_shell.c + pd_<role>.c; exactly one definition of oc_pd_run()
 * is linked into each binary (selected by the Makefile).
 */

#include "pd_common.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>

extern int oc_pd_run(oc_ctx *c);

int main(int argc, char **argv) {
    oc_ctx c;
    int rc = oc_pd_parse_args(argc, argv, &c);
    if (rc == 1) return 0;
    if (rc) return 2;

    oc_fault_configure(NULL);
    if (oc_pd_attach(&c)) return 2;

    /* per-PD log file: keeps multi-process output readable (setup-time I/O) */
    {
        char path[192];
        snprintf(path, sizeof path, "log-%s-%s.log", c.run, oc_role_name(c.self));
        FILE *lf = fopen(path, "a");
        if (lf) {
            fflush(stderr);
            dup2(fileno(lf), STDERR_FILENO);
            fclose(lf);
        }
    }

    oc_log(oc_role_name(c.self), "started (pid %d, run %s)", getpid(), c.run);
    return oc_pd_run(&c);
}
