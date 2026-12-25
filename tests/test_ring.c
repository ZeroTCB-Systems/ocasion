/* test_ring.c - SPSC ring + bounce pages: sequential, wrap, full, concurrent */
#include "common.h"
#include "ocasion.h"
#include <string.h>
#include <pthread.h>
#include <sched.h>

#define NSEQ 1000
#define NCON 100000

static oc_channel ch;
static _Atomic uint64_t bad_payload;
static uint64_t consumed;

static void fill_msg(uint32_t seq, uint32_t len, uint8_t *pay) {
    for (uint32_t i = 0; i < len; i++) pay[i] = (uint8_t)(seq * 7 + i);
}

static void *prod_fn(void *arg) {
    (void)arg;
    static uint8_t p[OC_MAX_PAYLOAD];
    for (uint32_t s = 1; s <= NCON; s++) {
        oc_msg_hdr h = oc_msg_new(OC_PD_APPD, OC_PD_MONITOR, OC_OP_PING, s, 64);
        fill_msg(s, 64, p);
        while (!oc_ring_push(&ch, &h, p)) sched_yield();
    }
    return NULL;
}

static void *cons_fn(void *arg) {
    (void)arg;
    uint8_t g[OC_MAX_PAYLOAD], want[64];
    oc_msg_hdr h;
    uint32_t len;
    uint64_t got_n = 0;
    for (;;) {
        if (oc_ring_pop(&ch, &h, g, &len)) {
            got_n++;
            if (h.seq % 997 == 0) {
                for (uint32_t i = 0; i < 64; i++) want[i] = (uint8_t)(h.seq * 7 + i);
                if (len != 64 || memcmp(g, want, 64)) bad_payload++;
            }
            if (got_n == NCON) break;
        } else {
            sched_yield();
        }
    }
    consumed = got_n;
    return NULL;
}

int main(void) {
    oc_ring_init(&ch);

    /* sequential push/pop with payload integrity: fill, drain as we go */
    static uint8_t pay[OC_MAX_PAYLOAD], got[OC_MAX_PAYLOAD];
    uint32_t next_pop = 1;
    for (uint32_t s = 1; s <= NSEQ; s++) {
        oc_msg_hdr h = oc_msg_new(OC_PD_APPD, OC_PD_MONITOR, OC_OP_PING, s, 100);
        fill_msg(s, 100, pay);
        CHECK(oc_ring_push(&ch, &h, pay));
        while (oc_ring_count(&ch) == OC_RING_SLOTS) {
            oc_msg_hdr r;
            uint32_t len;
            CHECK(oc_ring_pop(&ch, &r, got, &len));
            CHECK(r.seq == next_pop && r.len == 100 && len == 100);
            uint8_t want[100];
            for (uint32_t i = 0; i < 100; i++) want[i] = (uint8_t)(next_pop * 7 + i);
            CHECK(memcmp(got, want, 100) == 0);
            next_pop++;
        }
    }
    /* drain-as-you-go pops one whenever the ring hits capacity, so it ends
     * exactly one slot below full */
    CHECK(oc_ring_count(&ch) == OC_RING_SLOTS - 1);
    while (oc_ring_count(&ch)) {
        oc_msg_hdr r;
        uint32_t len;
        CHECK(oc_ring_pop(&ch, &r, got, &len));
        CHECK(r.seq == next_pop);
        next_pop++;
    }
    CHECK(next_pop == NSEQ + 1);
    CHECK(oc_ring_count(&ch) == 0);

    /* full behavior: exactly OC_RING_SLOTS fit, next drops */
    for (unsigned i = 0; i < OC_RING_SLOTS; i++) {
        oc_msg_hdr h = oc_msg_new(OC_PD_APPD, OC_PD_MONITOR, OC_OP_PING, i, 8);
        CHECK(oc_ring_push(&ch, &h, "12345678"));
    }
    oc_msg_hdr h2 = oc_msg_new(OC_PD_APPD, OC_PD_MONITOR, OC_OP_PING, 99, 8);
    CHECK(!oc_ring_push(&ch, &h2, "12345678"));
    CHECK(atomic_load(&ch.ring.dropped) == 1);
    uint32_t popped = 0;
    oc_msg_hdr h;
    uint32_t len;
    while (oc_ring_pop(&ch, &h, got, &len)) popped++;
    CHECK(popped == OC_RING_SLOTS);
    CHECK(oc_ring_push(&ch, &h2, "12345678"));   /* wrap works */
    CHECK(oc_ring_pop(&ch, &h, got, &len));
    CHECK(h.seq == 99);

    /* concurrent SPSC: 2 threads, 100k msgs, payload integrity sampled */
    oc_ring_init(&ch);
    pthread_t producer, consumer;
    pthread_create(&consumer, NULL, cons_fn, NULL);
    pthread_create(&producer, NULL, prod_fn, NULL);
    pthread_join(producer, NULL);
    pthread_join(consumer, NULL);
    CHECK(consumed == NCON);
    CHECK(atomic_load(&bad_payload) == 0);
    CHECK(atomic_load(&ch.ring.pushed) == NCON);
    CHECK(atomic_load(&ch.ring.popped) == NCON);

    return TEST_RESULT("test_ring");
}
