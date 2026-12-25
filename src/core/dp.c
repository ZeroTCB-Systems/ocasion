/* dp.c - bounds-checked packet parsing; primary fuzz target */
#include "dp.h"
#include <string.h>

static inline uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static inline uint32_t rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

uint16_t oc_ip_checksum(const uint8_t *hdr, size_t hdr_len) {
    if (hdr_len < OC_IPV4_MIN_HDR || (hdr_len & 1u)) return 0;
    uint32_t sum = 0;
    for (size_t i = 0; i < hdr_len; i += 2)
        sum += rd16(hdr + i);
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint16_t)(~sum & 0xFFFFu);
}

int oc_dp_parse(const uint8_t *frame, size_t n, oc_parsed *out) {
    if (!frame || !out || n < OC_ETH_HDR) return -1;
    memset(out, 0, sizeof(*out));
    memcpy(out->eth_dst, frame, 6);
    memcpy(out->eth_src, frame + 6, 6);
    out->eth_type = rd16(frame + 12);
    if (out->eth_type != 0x0800) return -1;           /* IPv4 only */

    if (n < OC_ETH_HDR + OC_IPV4_MIN_HDR) return -1;
    const uint8_t *ip = frame + OC_ETH_HDR;
    out->ip_ver = ip[0] >> 4;
    out->ip_ihl = ip[0] & 0x0Fu;
    if (out->ip_ver != 4 || out->ip_ihl < 5) return -1;
    size_t ihl = out->ip_ihl * 4u;
    if (n - OC_ETH_HDR < ihl) return -1;
    uint16_t tot = rd16(ip + 2);
    if (tot < ihl) return -1;
    /* frame must contain the full IP datagram (or it is truncated) */
    if (n - OC_ETH_HDR < tot) return -1;

    uint16_t csum = oc_ip_checksum(ip, ihl);
    out->ip_csum_ok = (csum == 0x0000u);
    out->ip_proto = ip[9];
    out->ip_src = rd32(ip + 12);
    out->ip_dst = rd32(ip + 16);

    if (out->ip_proto == 17 || out->ip_proto == 6) {   /* UDP / TCP */
        if (tot < ihl + 4u) return -1;
        const uint8_t *l4 = ip + ihl;
        size_t l4_max = tot - ihl;
        out->proto = out->ip_proto;
        out->sport = rd16(l4);
        out->dport = rd16(l4 + 2);
        if (out->proto == 17) {
            if (l4_max < OC_UDP_HDR) return -1;
            uint16_t ulen = rd16(l4 + 4);
            if (ulen < OC_UDP_HDR || ulen > l4_max) return -1;
            out->payload = l4 + OC_UDP_HDR;
            out->plen = ulen - OC_UDP_HDR;
        }
        /* TCP: ports only; payload handling out of scope for the demo */
    }
    return 0;
}

static inline void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

size_t oc_dp_build_udp(uint8_t *out, size_t cap,
                       const uint8_t eth_dst[6], const uint8_t eth_src[6],
                       uint32_t ip_src, uint32_t ip_dst,
                       uint16_t sport, uint16_t dport,
                       const uint8_t *payload, size_t plen) {
    if (plen > OC_MAX_PAYLOAD) return 0;
    size_t ip_len = OC_IPV4_MIN_HDR + OC_UDP_HDR + plen;
    size_t total = OC_ETH_HDR + ip_len;
    if (total > cap) return 0;

    memcpy(out, eth_dst, 6);
    memcpy(out + 6, eth_src, 6);
    wr16(out + 12, 0x0800);

    uint8_t *ip = out + OC_ETH_HDR;
    ip[0] = 0x45; ip[1] = 0;                 /* ver4 ihl5, DSCP */
    wr16(ip + 2, (uint16_t)ip_len);
    wr16(ip + 4, 0);                          /* id */
    wr16(ip + 6, 0x4000);                     /* DF */
    ip[8] = 64;                               /* TTL */
    ip[9] = 17;                               /* UDP */
    wr16(ip + 10, 0);                         /* csum placeholder */
    wr32(ip + 12, ip_src);
    wr32(ip + 16, ip_dst);
    wr16(ip + 10, oc_ip_checksum(ip, OC_IPV4_MIN_HDR));

    uint8_t *udp = ip + OC_IPV4_MIN_HDR;
    wr16(udp, sport);
    wr16(udp + 2, dport);
    wr16(udp + 4, (uint16_t)(OC_UDP_HDR + plen));
    wr16(udp + 6, 0);                         /* csum: 0 = not used (IPv4 ok) */
    if (plen) memcpy(udp + OC_UDP_HDR, payload, plen);
    return total;
}
