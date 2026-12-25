/* test_dp.c - bounds-checked frame parse/build + sim frame fixtures */
#include "common.h"
#include "src/core/dp.h"
#include <string.h>

int main(void) {
    oc_parsed p;

    /* build -> parse roundtrip */
    uint8_t frame[1600];
    const char *msg = "hello ocasion";
    size_t n = oc_dp_build_udp(frame, sizeof frame,
                               (const uint8_t *)"\x02\x00\x00\x00\x00\x01",
                               (const uint8_t *)"\x02\x00\x00\x00\x00\x02",
                               (10u << 24) | 9u, (10u << 24) | 1u,
                               5000, 7777, (const uint8_t *)msg, strlen(msg));
    CHECK(n == 14 + 20 + 8 + strlen(msg));
    CHECK(oc_dp_parse(frame, n, &p) == 0);
    CHECK(p.eth_type == 0x0800);
    CHECK(p.ip_ver == 4 && p.ip_ihl == 5);
    CHECK(p.proto == 17 && p.sport == 5000 && p.dport == 7777);
    CHECK(p.ip_csum_ok);
    CHECK(p.plen == strlen(msg));
    CHECK(p.payload && memcmp(p.payload, msg, strlen(msg)) == 0);

    /* corrupted checksum detected (ip header checksum at frame[14+10]) */
    frame[24] ^= 0x01;
    CHECK(oc_dp_parse(frame, n, &p) == 0 && !p.ip_csum_ok);
    frame[24] ^= 0x01;

    /* truncated frames rejected */
    for (size_t bad = 0; bad < 14; bad++) CHECK(oc_dp_parse(frame, bad, &p) == -1);
    CHECK(oc_dp_parse(frame, 14, &p) == -1);        /* no IP */
    CHECK(oc_dp_parse(frame, 14 + 10, &p) == -1);   /* truncated IP */

    /* non-IPv4 ethertype rejected */
    frame[12] = 0x86; frame[13] = 0xdd;   /* IPv6 */
    CHECK(oc_dp_parse(frame, n, &p) == -1);
    frame[12] = 0x08; frame[13] = 0x00;

    /* ip version 5 rejected */
    frame[14] = 0x55;
    CHECK(oc_dp_parse(frame, n, &p) == -1);
    frame[14] = 0x45;

    /* udp length lie rejected */
    CHECK(oc_dp_parse(frame, n, &p) == 0);
    frame[14 + 20 + 4] = 0xFF;   /* udp len high byte */
    CHECK(oc_dp_parse(frame, n, &p) == -1);

    /* TCP frame: ports parsed, no payload */
    uint8_t tcp[64];
    memset(tcp, 0, sizeof tcp);
    tcp[12] = 0x08; tcp[13] = 0x00;
    tcp[14] = 0x45; tcp[15] = 0;
    tcp[16] = 0; tcp[17] = 40;
    tcp[23] = 6;   /* proto TCP */
    tcp[14 + 20 + 2] = 0x00; tcp[14 + 20 + 3] = 0x16;  /* dport 22 */
    CHECK(oc_dp_parse(tcp, sizeof tcp, &p) == 0);
    CHECK(p.proto == 6 && p.dport == 22 && p.payload == NULL && p.plen == 0);

    /* sim fixtures all parse */
    for (unsigned i = 0; i < oc_sim_frame_count(); i++) {
        const uint8_t *f; const char *d;
        size_t fl = oc_sim_frame((int)i, &f, &d);
        CHECK(f && d && fl > 0);
        CHECK(oc_dp_parse(f, fl, &p) == 0);
    }

    return TEST_RESULT("test_dp");
}
