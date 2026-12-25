/* dp.h - Ethernet/IPv4/UDP/TCP frame parsing and building (in-place, no alloc) */
#ifndef OC_DP_H
#define OC_DP_H

#include "ocasion.h"

#define OC_ETH_HDR      14u
#define OC_IPV4_MIN_HDR 20u
#define OC_UDP_HDR      8u

typedef struct oc_parsed {
    uint8_t  eth_dst[6], eth_src[6];
    uint16_t eth_type;        /* host order */
    uint8_t  ip_ver, ip_ihl;
    uint32_t ip_src, ip_dst;  /* host order */
    uint8_t  ip_proto;
    bool     ip_csum_ok;
    uint16_t sport, dport;    /* host order; 0 if not UDP/TCP */
    uint8_t  proto;           /* 6=TCP 17=UDP else 0 */
    const uint8_t *payload;   /* UDP payload only (points into frame) */
    size_t   plen;
} oc_parsed;

/* parse in place; 0 ok, -1 malformed (never reads out of bounds) */
int oc_dp_parse(const uint8_t *frame, size_t n, oc_parsed *out);

/* build a UDP/IPv4/Ethernet reply frame; returns total size or 0 on error */
size_t oc_dp_build_udp(uint8_t *out, size_t cap,
                       const uint8_t eth_dst[6], const uint8_t eth_src[6],
                       uint32_t ip_src, uint32_t ip_dst,
                       uint16_t sport, uint16_t dport,
                       const uint8_t *payload, size_t plen);

uint16_t oc_ip_checksum(const uint8_t *hdr, size_t hdr_len);

/* canned demo frames live in sim_source.c */
size_t oc_sim_frame(int idx, const uint8_t **buf, const char **desc);
unsigned oc_sim_frame_count(void);

#endif /* OC_DP_H */
