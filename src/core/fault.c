/* fault.c - deterministic fault injection */
#include "fault.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define OC_FAULT_MAX 16

typedef struct {
    char   id[32];
    int    mode;        /* 0=off 1=once 2=always 3=prob */
    float  prob;
    int    consumed;
} oc_fault_point;

static oc_fault_point g_points[OC_FAULT_MAX];
static unsigned g_npoints;
static uint64_t g_hits;
static uint64_t g_rng = 0x9E3779B97F4A7C15ull; /* fixed seed => deterministic */

void oc_fault_configure(const char *spec) {
    g_npoints = 0;               /* reconfigure replaces the point table */
    if (!spec) spec = getenv("OCASION_FAULT");
    if (!spec || !*spec) return;
    char buf[256];
    {
        size_t n = strlen(spec);
        if (n >= sizeof buf) n = sizeof buf - 1;
        memcpy(buf, spec, n);
        buf[n] = 0;
    }
    char *save = NULL;
    for (char *tok = strtok_r(buf, ";", &save); tok; tok = strtok_r(NULL, ";", &save)) {
        if (g_npoints >= OC_FAULT_MAX) return;
        char *eq = strchr(tok, '=');
        if (!eq) continue;
        *eq = 0;
        char *id = tok, *mode = eq + 1;
        oc_fault_point *p = &g_points[g_npoints];
        snprintf(p->id, sizeof p->id, "%s", id);
        p->consumed = 0;
        if (strcmp(mode, "once") == 0)        { p->mode = 1; }
        else if (strcmp(mode, "always") == 0) { p->mode = 2; }
        else {
            p->prob = (float)atof(mode);
            p->mode = (p->prob > 0.0f && p->prob <= 1.0f) ? 3 : 0;
        }
        g_npoints++;
    }
}

bool oc_fault(const char *id) {
    for (unsigned i = 0; i < g_npoints; i++) {
        oc_fault_point *p = &g_points[i];
        if (strcmp(p->id, id)) continue;
        bool fire = false;
        switch (p->mode) {
        case 1: fire = (p->consumed == 0); break;
        case 2: fire = true; break;
        case 3:
            /* xorshift64*; deterministic per process */
            g_rng ^= g_rng >> 12;
            g_rng ^= g_rng << 25;
            g_rng ^= g_rng >> 27;
            fire = (((g_rng * 0x2545F4914F6CDD1Dull) >> 33) / 4294967296.0) < p->prob;
            break;
        default: fire = false;
        }
        if (fire) { p->consumed++; g_hits++; }
        return fire;
    }
    return false;
}

uint64_t oc_fault_hits(void) { return g_hits; }
