/*
 * Ocasion - a hard-focused gateway OS prototype (MikroMetalOS competitor)
 * Public types and constants. Single source of truth.
 *
 * Design: same PD architecture as MikroMetalOS, real auditable code,
 * weaker guarantees (Linux processes instead of seL4 kernel isolation).
 * Steady-state discipline: no dynamic allocation inside PDs. All setup-time
 * allocation happens in the monitor before PDs start serving traffic.
 */
#ifndef OCASION_H
#define OCASION_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdatomic.h>

#define OC_VERSION "v0.6.18-rc3"

/* ---- geometry -------------------------------------------------------- */
#define OC_PAGE_SIZE   4096u
#define OC_RING_SLOTS  32u               /* bounce pages per channel      */
#define OC_MSG_HDR_SIZE 48u
#define OC_MAX_PAYLOAD (OC_PAGE_SIZE - OC_MSG_HDR_SIZE)  /* 4048 */
#define OC_MAX_PDS     8
#define OC_MAX_FIELDS  4
#define OC_MAX_MSG_LEN 2048u             /* max frame size on the wire    */

/* ---- PD identifiers --------------------------------------------------- */
typedef enum {
    OC_PD_MONITOR = 0,
    OC_PD_POLICY  = 1,
    OC_PD_VAULT   = 2,
    OC_PD_NETIN   = 3,
    OC_PD_DATAPLANE = 4,
    OC_PD_APPD    = 5,
    OC_PD_UNKNOWN = 255
} oc_pd_id;

static inline const char *oc_pd_name(unsigned id) {
    switch ((oc_pd_id)id) {
    case OC_PD_MONITOR:   return "monitor";
    case OC_PD_POLICY:    return "policy";
    case OC_PD_VAULT:     return "vault";
    case OC_PD_NETIN:     return "netin";
    case OC_PD_DATAPLANE: return "dataplane";
    case OC_PD_APPD:      return "appd";
    default:              return "?";
    }
}

/* parse "appd" -> OC_PD_APPD; "*" -> OC_PD_WILD (254) */
#define OC_PD_WILD 254u
int oc_pd_parse(const char *name, uint32_t *out); /* in policy.c */

/* ---- operations ------------------------------------------------------- */
typedef enum {
    OC_OP_PING        = 1,
    OC_OP_POLICY_LOAD = 2,
    OC_OP_POLICY_QUERY= 3,
    OC_OP_AUDIT       = 4,
    OC_OP_DONE        = 5,
    OC_OP_PK_GET      = 10,
    OC_OP_KEM_ENCAP   = 11,
    OC_OP_KEM_DECAPS  = 12,
    OC_OP_SEAL        = 13,
    OC_OP_OPEN        = 14,
    OC_OP_SIGN        = 15,
    OC_OP_VERIFY      = 16,
    OC_OP_FRAME_IN    = 20,
    OC_OP_FRAME_OUT   = 21,
    OC_OP_UDP_DELIVER = 22,
    OC_OP_UDP_SEND    = 23,
    OC_OP_LOG         = 24,   /* Microkit serial-plane relay (mk_serial.c):
                                 child PDs ship their oc_log() lines to the
                                 broker over the EXISTING policy-plane ring
                                 (a transport proven in every SDK config);
                                 the broker intercepts before policy and
                                 writes the line to the serial plane. */
    OC_OP_ECHO_REQ    = 30,
    OC_OP_ECHO_RSP    = 31,
    OC_OP_STATS       = 40,
    OC_OP_SHUTDOWN    = 50
} oc_op;

const char *oc_op_name(uint32_t op);          /* policy.c */

/* ---- message header (lives at offset 0 of every bounce page) ---------- */
#define OC_MSG_MAGIC 0x4F435331u   /* "OCS1" */
typedef struct oc_msg_hdr {
    uint32_t magic;
    uint32_t src;                  /* oc_pd_id of sender           */
    uint32_t dst;                  /* oc_pd_id of receiver         */
    uint32_t op;                   /* oc_op                        */
    uint32_t len;                  /* payload bytes, <= OC_MAX_PAYLOAD */
    uint32_t fields[OC_MAX_FIELDS];/* op-specific; UDP: f0=sport f1=dport */
    uint32_t seq;
    uint32_t flags;
    uint32_t reserved;             /* keeps hdr at 48B for future use */
} oc_msg_hdr;   /* 48 bytes */

_Static_assert(sizeof(oc_msg_hdr) == OC_MSG_HDR_SIZE, "hdr must be 48B");

/* ---- error / status codes (carried in reply fields[0]) ---------------- */
#define OC_OK              0u
#define OC_ERR_GENERIC     1u
#define OC_ERR_BUSY        2u
#define OC_ERR_BADARG      3u
#define OC_ERR_NOCRYPTO    4u
#define OC_ERR_NOROOM      5u
#define OC_ERR_NOKEY       6u

/* ---- verdicts --------------------------------------------------------- */
typedef enum {
    OC_VERDICT_ALLOW      = 0,
    OC_VERDICT_DENY       = 1,
    OC_VERDICT_DENY_RATE  = 2,
    OC_VERDICT_NO_POLICY  = 3,    /* deny: no rule matched (fail-closed) */
    OC_VERDICT_NO_ENGINE  = 4     /* deny: no policy loaded yet at boot  */
} oc_verdict;

static inline const char *oc_verdict_name(oc_verdict v) {
    switch (v) {
    case OC_VERDICT_ALLOW:     return "ALLOW";
    case OC_VERDICT_DENY:      return "DENY";
    case OC_VERDICT_DENY_RATE: return "DENY_RATE";
    case OC_VERDICT_NO_POLICY: return "DENY_NOPOLICY";
    case OC_VERDICT_NO_ENGINE: return "DENY_NOENGINE";
    default:                   return "?";
    }
}

/* ---- IPC channel: SPSC ring over N bounce pages ------------------------
 * Writer: claims page (head & mask), fills hdr+payload, publishes head+1.
 * Reader: observes head, copies out page (tail & mask), releases tail+1.
 * Page index == slot index, so a page is writable iff head-tail < slots.
 * Lock-free, single-producer single-consumer, no malloc, no futex.
 */
typedef struct oc_ring {
    _Atomic uint32_t head;         /* free-running writer index */
    _Atomic uint32_t tail;         /* free-running reader index */
    uint32_t slots;                /* == OC_RING_SLOTS */
    uint32_t pad0;
    _Atomic uint64_t pushed;
    _Atomic uint64_t popped;
    _Atomic uint64_t dropped;
    char pad[24];
} oc_ring;

typedef struct oc_channel {
    oc_ring ring;
    _Alignas(OC_PAGE_SIZE) uint8_t pages[OC_RING_SLOTS][OC_PAGE_SIZE];
} oc_channel;   /* 64 + 32*4096 = 131136 bytes */

void oc_ring_init(oc_channel *ch);
bool oc_ring_push(oc_channel *ch, const oc_msg_hdr *h, const void *payload);
bool oc_ring_pop(oc_channel *ch, oc_msg_hdr *h, void *payload /*>=4048*/,
                 uint32_t *len_out);
uint32_t oc_ring_count(const oc_channel *ch);

/* build a request header */
static inline oc_msg_hdr oc_msg_new(uint32_t src, uint32_t dst, uint32_t op,
                                    uint32_t seq, uint32_t len) {
    oc_msg_hdr h;
    h.magic = OC_MSG_MAGIC; h.src = src; h.dst = dst; h.op = op;
    h.len = len; h.seq = seq; h.flags = 0;
    for (int i = 0; i < OC_MAX_FIELDS; i++) h.fields[i] = 0;
    return h;
}

#endif /* OCASION_H */
