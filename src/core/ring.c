/* ring.c - lock-free SPSC ring of 4KB bounce pages (see ocasion.h) */
#include "ocasion.h"
#include <string.h>

void oc_ring_init(oc_channel *ch) {
    memset(ch, 0, sizeof(*ch));
    atomic_store_explicit(&ch->ring.head, 0, memory_order_relaxed);
    atomic_store_explicit(&ch->ring.tail, 0, memory_order_relaxed);
    ch->ring.slots = OC_RING_SLOTS;
    atomic_store_explicit(&ch->ring.pushed, 0, memory_order_relaxed);
    atomic_store_explicit(&ch->ring.popped, 0, memory_order_relaxed);
    atomic_store_explicit(&ch->ring.dropped, 0, memory_order_relaxed);
}

uint32_t oc_ring_count(const oc_channel *ch) {
    uint32_t h = atomic_load_explicit(&ch->ring.head, memory_order_acquire);
    uint32_t t = atomic_load_explicit(&ch->ring.tail, memory_order_relaxed);
    return h - t;
}

bool oc_ring_push(oc_channel *ch, const oc_msg_hdr *h, const void *payload) {
    oc_ring *r = &ch->ring;
    uint32_t head = atomic_load_explicit(&r->head, memory_order_relaxed);
    uint32_t tail = atomic_load_explicit(&r->tail, memory_order_acquire);
    if (head - tail >= r->slots) {              /* full: bounded drop */
        atomic_fetch_add_explicit(&r->dropped, 1, memory_order_relaxed);
        return false;
    }
    uint8_t *page = ch->pages[head & (r->slots - 1)];
    oc_msg_hdr hm = *h;
    hm.magic = OC_MSG_MAGIC;
    if (hm.len > OC_MAX_PAYLOAD) hm.len = OC_MAX_PAYLOAD;
    memcpy(page, &hm, OC_MSG_HDR_SIZE);
    if (hm.len && payload) memcpy(page + OC_MSG_HDR_SIZE, payload, hm.len);
    atomic_store_explicit(&r->head, head + 1, memory_order_release);
    atomic_fetch_add_explicit(&r->pushed, 1, memory_order_relaxed);
    return true;
}

bool oc_ring_pop(oc_channel *ch, oc_msg_hdr *h, void *payload, uint32_t *len_out) {
    oc_ring *r = &ch->ring;
    uint32_t tail = atomic_load_explicit(&r->tail, memory_order_relaxed);
    uint32_t head = atomic_load_explicit(&r->head, memory_order_acquire);
    if (head == tail) return false;             /* empty */
    const uint8_t *page = ch->pages[tail & (r->slots - 1)];
    memcpy(h, page, OC_MSG_HDR_SIZE);
    uint32_t n = h->len;
    if (n > OC_MAX_PAYLOAD) n = OC_MAX_PAYLOAD;
    if (n && payload) memcpy(payload, page + OC_MSG_HDR_SIZE, n);
    *len_out = n;
    atomic_store_explicit(&r->tail, tail + 1, memory_order_release);
    atomic_fetch_add_explicit(&r->popped, 1, memory_order_relaxed);
    return true;
}
