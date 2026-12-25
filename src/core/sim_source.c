/* sim_source.c - canned demo frames (built once at startup, reused) */
#include "dp.h"
#include <string.h>

static uint8_t fr0[1600], fr1[64], fr2[2100], fr3[128];
static size_t  n0, n1, n2, n3;
static const char *d0, *d1, *d2, *d3;
static int built;

static const uint8_t mac_a[6] = {0x02,0x00,0x00,0x00,0x00,0x01};
static const uint8_t mac_b[6] = {0x02,0x00,0x00,0x00,0x00,0x02};

static void build_all(void) {
    if (built) return;
    built = 1;

    /* frame 0: UDP 10.0.0.9:5000 -> 10.0.0.1:7777 "hello ocasion" (allowed) */
    const char *msg = "hello ocasion";
    n0 = oc_dp_build_udp(fr0, sizeof fr0, mac_a, mac_b,
                         (10u<<24)|(0u<<16)|(0u<<8)|9u, (10u<<24)|1u,
                         5000, 7777, (const uint8_t *)msg, strlen(msg));
    d0 = "udp 10.0.0.9:5000 -> 10.0.0.1:7777 payload='hello ocasion'";

    /* frame 1: TCP to port 22 (policy deny: only UDP dport 7777 may deliver) */
    memset(fr1, 0, sizeof fr1);
    {
        uint8_t *f = fr1;
        memcpy(f, mac_a, 6); memcpy(f + 6, mac_b, 6);
        f[12] = 0x08; f[13] = 0x00;
        uint8_t *ip = f + 14;
        ip[0] = 0x45; ip[1] = 0;
        ip[2] = 0; ip[3] = 40;              /* totlen 40 */
        ip[8] = 64; ip[9] = 6;              /* TCP */
        ip[12] = 10; ip[13] = 0; ip[14] = 0; ip[15] = 9;
        ip[16] = 10; ip[17] = 0; ip[18] = 0; ip[19] = 1;
        uint8_t *tcp = ip + 20;
        tcp[0] = 0x13; tcp[1] = 0x88;       /* sport 5000 */
        tcp[2] = 0x00; tcp[3] = 0x16;       /* dport 22 */
        n1 = 14 + 40;
    }
    d1 = "tcp dport=22 (ssh - should be DENIED by policy)";

    /* frame 2: UDP payload 1900 -> total 1942 > 1514 (len bound deny) */
    uint8_t big[1900];
    memset(big, 'A', sizeof big);
    n2 = oc_dp_build_udp(fr2, sizeof fr2, mac_a, mac_b,
                         (10u<<24)|9u, (10u<<24)|1u, 5001, 7777, big, sizeof big);
    d2 = "udp len 1942 > 1514 (should be DENIED by len bound)";

    /* frame 3: UDP to dport 9999 (policy ALLOW passes to dataplane; dataplane
     * drops it because only 7777 is served - shows both layers at work) */
    const char *msg3 = "other-port";
    n3 = oc_dp_build_udp(fr3, sizeof fr3, mac_a, mac_b,
                         (10u<<24)|9u, (10u<<24)|1u, 5002, 9999,
                         (const uint8_t *)msg3, strlen(msg3));
    d3 = "udp dport=9999 (ALLOW by policy, dropped by dataplane filter)";
}

unsigned oc_sim_frame_count(void) { build_all(); return 4; }

size_t oc_sim_frame(int idx, const uint8_t **buf, const char **desc) {
    build_all();
    switch (idx) {
    case 0: *buf = fr0; *desc = d0; return n0;
    case 1: *buf = fr1; *desc = d1; return n1;
    case 2: *buf = fr2; *desc = d2; return n2;
    case 3: *buf = fr3; *desc = d3; return n3;
    default: *buf = 0; *desc = 0; return 0;
    }
}
