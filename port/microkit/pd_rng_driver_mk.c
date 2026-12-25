/*
 * pd_rng_driver_mk.c - Microkit port: sDDF-shaped virtio-rng DRIVER PD.
 *
 * Third hardware plane in the image (after eth_driver and timer_driver):
 * the ONLY PD that touches the virtio-rng device, and the producer of the
 * vault's key-generation entropy.
 *
 * Device: QEMU virt virtio-mmio bus.1 (0x0a000000 + 0x200), modern (v2)
 * transport, device ID 4 (entropy source), GIC INTID 49 (SPI 17, edge).
 * run_qemu.sh attaches it as `-device virtio-rng-device,bus=virtio-mmio-bus.1`
 * backed by QEMU's rng-builtin backend (host getrandom). Microkit frames are
 * 4 KiB minimum but virtio-mmio slots are 0x200 apart, so this driver maps
 * the SAME register page as eth_driver (region_net_regs) and accesses its
 * register block at +0x200 - each driver only ever touches its own 0x200
 * block (shared-page caveat recorded in PORT_NOTES.md / ENTROPY_PORT.md).
 *
 * Shape (mirrors the sDDF driver/client split of the net and timer planes):
 *   - driver owns the device, its IRQ (ch 0) and the DMA staging memory;
 *   - the vault PD is the single client over a notify-only channel (ch 1)
 *     plus the shared entropy pool region (mk_entropy.h): driver writes,
 *     vault reads, never the other way round;
 *   - the vault NEVER sees device registers - entropy crosses a policy-free
 *     but capability-bounded byte ring, the same trust boundary shape as
 *     the timer tick (no shared memory, no ppcall) and the net rings.
 *
 * Flow: init() primes all 16 x 4 KiB WRITE descriptors, kicks the queue and
 * parks the completed bytes in the pool (bounded poll - QEMU completes
 * immediately, and the QEMU device model runs in the host process, so the
 * poll cannot deadlock the vCPU). Drained descriptors are PARKED while the
 * pool is full (the device is never fed faster than the vault consumes) and
 * re-offered by topup() - invoked by the device IRQ (ch 0) or a vault
 * refill notify (ch 1). The vault's fail-closed DRBG (mk_entropy.c) handles
 * any starvation; the driver itself only reports (errors counter), never
 * fabricates bytes.
 */
#include "mk_common.h"
#include "mk_entropy.h"
#include "sddf_qemu_aarch64_plat.h"
#include "src/core/log.h"
#include "src/core/fault.h"
/* virtio-mmio modern (v2) register layout - fields and offsets identical to
 * the vendored sddf transport header (sddf/include/sddf/virtio/transport/
 * mmio.h). Kept local so this driver does not drag sddf/util/printf.h (and
 * its sel4/sel4.h dependency) into the host typecheck (make microkit-sim). */
typedef volatile struct {
    uint32_t MagicValue;
    uint32_t Version;
    uint32_t DeviceID;
    uint32_t VendorID;
    uint32_t DeviceFeatures;
    uint32_t DeviceFeaturesSel;
    uint32_t _reserved0[2];
    uint32_t DriverFeatures;
    uint32_t DriverFeaturesSel;
    uint32_t _reserved1[2];
    uint32_t QueueSel;
    uint32_t QueueNumMax;
    uint32_t QueueNum;
    uint32_t _reserved2[2];
    uint32_t QueueReady;
    uint32_t _reserved3[2];
    uint32_t QueueNotify;
    uint32_t _reserved4[3];
    uint32_t InterruptStatus;
    uint32_t InterruptACK;
    uint32_t _reserved5[2];
    uint32_t Status;
    uint32_t _reserved6[3];
    uint32_t QueueDescLow;
    uint32_t QueueDescHigh;
    uint32_t _reserved7[2];
    uint32_t QueueDriverLow;
    uint32_t QueueDriverHigh;
    uint32_t _reserved8[2];
    uint32_t QueueDeviceLow;
    uint32_t QueueDeviceHigh;
    uint32_t _reserved9[21];
    uint32_t ConfigGeneration;
    uint32_t Config[0];
} oc_virtio_mmio_regs_t;

#define VIRTIO_MMIO_MAGIC_VALUE (0x74726976)

#include <string.h>

uint64_t oc_reg_rng;         /* patched by the microkit tool (setvar_vaddr) */

#define VIRTIO_DEVICE_ID_RNG 4u          /* virtio 1.x: entropy source */

/* status bits (same family as sddf common.h; kept local so the driver does
 * not drag in the net-specific sDDF config objects) */
#define ST_ACK  0x1u
#define ST_DRV  0x2u
#define ST_DRVOK 0x4u
#define ST_FEATOK 0x8u
#define ST_FAIL 0x80u

/* vring layout inside the hwring region (identity-mapped, dma-coherent bus) */
#define VRING_NUM        16u
#define VRING_DESC_OFF   0x0000u                          /* 16 x 16B */
#define VRING_AVAIL_OFF  0x0400u                          /* flags+idx+16+event */
#define VRING_USED_OFF   0x0800u                          /* flags+idx+16x8 */

#define VRING_DESC_F_WRITE 0x2u

#define POLL_MAX 5000000u    /* bounded used-ring poll (QEMU fills in us) */

/* consumed-but-not-offered descriptor ids (parked while the pool is full;
 * re-offered as the vault drains space) */
static uint16_t parked[VRING_NUM];
static uint32_t parked_n;

typedef struct {
    uint64_t addr;
    uint32_t len;
    uint16_t flags;
    uint16_t next;
} vq_desc_t;

typedef struct {
    uint16_t flags;
    uint16_t idx;
    uint16_t ring[VRING_NUM];
    uint16_t used_event;
} vq_avail_t;

typedef struct {
    uint16_t flags;
    uint16_t idx;
    struct {
        uint32_t id;
        uint32_t len;
    } ring[VRING_NUM];
} vq_used_t;

static volatile oc_virtio_mmio_regs_t *regs;
static vq_desc_t *desc;
static vq_avail_t *avail;
static vq_used_t *used;
static oc_rng_pool_t *pool;

static uint16_t last_seen;      /* used entries consumed so far */
static uint32_t posted;         /* device bytes parked in the pool */
static uint32_t kicked;         /* queue kicks issued */

static inline void oc_mb(void) { __asm__ volatile ("" ::: "memory"); }

static void fail(const char *why) {
    oc_log("rng-drv", "DEVICE ERROR: %s (vault will fail closed, not fall back)", why);
    if (pool) pool->errors++;
}

/* push completed device bytes into the pool ring (drop on full, never block) */
static void pool_push(const uint8_t *src, uint32_t len) {
    uint32_t avail_bytes = pool->size - (pool->wptr - pool->rptr);
    uint32_t take = len < avail_bytes ? len : avail_bytes;
    uint32_t pos = pool->wptr % pool->size;
    if (take) {
        if (pos + take <= pool->size) {
            memcpy((uint8_t *)pool->data + pos, src, take);
        } else {
            uint32_t first = pool->size - pos;
            memcpy((uint8_t *)pool->data + pos, src, first);
            memcpy((uint8_t *)pool->data, src + first, take - first);
        }
        pool->wptr += take;
        posted += take;
    }
    pool->dropped += len - take;
}

/* drain a SNAPSHOT of completed used entries: copy bytes into the pool,
 * then park each descriptor (re-offered by offer_parked() when the pool has
 * room). Snapshotting is what makes this safe against the device refilling
 * faster than we drain - without it the loop chases QEMU forever. */
static void drain_used(void) {
    uint16_t pending = used->idx;               /* snapshot, do not chase */
    while (last_seen != pending) {
        uint32_t id = used->ring[last_seen % VRING_NUM].id;
        uint32_t len = used->ring[last_seen % VRING_NUM].len;
        last_seen++;
        if (id >= VRING_NUM || len > OC_RNG_BUF_SIZE) {
            fail("bad used entry");
            continue;
        }
        pool_push((const uint8_t *)OC_RNG_HWDATA_VADDR + (size_t)id * OC_RNG_BUF_SIZE, len);
        if (parked_n < VRING_NUM) parked[parked_n++] = (uint16_t)id;
    }
}

/* re-offer parked descriptors while the pool has room for a full buffer */
static void offer_parked(void) {
    while (parked_n > 0
           && (pool->size - (pool->wptr - pool->rptr)) >= OC_RNG_BUF_SIZE) {
        uint16_t id = parked[--parked_n];
        uint16_t aidx = avail->idx;
        avail->ring[aidx % VRING_NUM] = id;
        oc_mb();
        avail->idx = (uint16_t)(aidx + 1);
        oc_mb();
        regs->QueueNotify = 0;
        kicked++;
    }
}

/* one topup round: offer parked buffers, bounded-poll for completions, park
 * them, bump seq, notify the vault. Called from init(), the IRQ path and the
 * vault refill notify - a slow device just means callers retry. */
static void topup(void) {
    offer_parked();
    for (uint32_t i = 0; used->idx != avail->idx && i < POLL_MAX; i++) {
        oc_mb();
    }
    drain_used();

    oc_mb();
    pool->seq++;                              /* vault's refill probe watches this */
    oc_mb();
    if (pool->ready == 0) pool->ready = 1;
    microkit_notify(OC_RNG_CH_VAULT);
}

void init(void) {
    oc_fault_configure(NULL);
    pool = (oc_rng_pool_t *)(uintptr_t)oc_reg_rng;
    memset((void *)pool, 0, sizeof *pool);    /* driver is the sole first writer */
    oc_mb();

    /* pool metadata must be live before the first fill: pool_push() uses
     * size, and the vault (which boots later) gates on magic+ready */
    pool->size = OC_RNG_POOL_DATA;

    regs = (volatile oc_virtio_mmio_regs_t *)(uintptr_t)(OC_RNG_REGS_PADDR + OC_RNG_REGS_OFF);
    desc  = (vq_desc_t *)(uintptr_t)(OC_RNG_HWRING_VADDR + VRING_DESC_OFF);
    avail = (vq_avail_t *)(uintptr_t)(OC_RNG_HWRING_VADDR + VRING_AVAIL_OFF);
    used  = (vq_used_t *)(uintptr_t)(OC_RNG_HWRING_VADDR + VRING_USED_OFF);

    /* probe (virtio-mmio spec 4.2.3.1, same dance as the sDDF net driver) */
    if (regs->MagicValue != VIRTIO_MMIO_MAGIC_VALUE) { fail("bad magic"); return; }
    if (regs->Version != 0x2)          { fail("not virtio v2 (modern)"); return; }
    if (regs->DeviceID != VIRTIO_DEVICE_ID_RNG) { fail("DeviceID != 4 (entropy)"); return; }

    regs->Status = 0;                         /* reset */
    regs->Status = ST_ACK;
    regs->Status = ST_ACK | ST_DRV;

    /* accept VIRTIO_F_VERSION_1 = overall bit 32 = sel-1 bit 0; no sel-0
     * features are required by the entropy device */
    regs->DeviceFeaturesSel = 0;
    (void)regs->DeviceFeatures;
    regs->DriverFeaturesSel = 0;
    regs->DriverFeatures = 0;
    regs->DriverFeaturesSel = 1;
    regs->DriverFeatures = 1;

    regs->Status = ST_ACK | ST_DRV | ST_FEATOK;
    if (!(regs->Status & ST_FEATOK)) { fail("FEATURES_OK refused"); return; }

    /* single vq: 16 descs, one 4 KiB WRITE buffer each */
    regs->QueueSel = 0;
    uint32_t qmax = regs->QueueNumMax;
    if (qmax < VRING_NUM) { fail("queue too small"); return; }
    regs->QueueNum = VRING_NUM;
    regs->QueueDescLow   = (uint32_t)((OC_RNG_HWRING_PADDR + VRING_DESC_OFF)  & 0xffffffffu);
    regs->QueueDescHigh  = (uint32_t)((OC_RNG_HWRING_PADDR + VRING_DESC_OFF)  >> 32);
    regs->QueueDriverLow = (uint32_t)((OC_RNG_HWRING_PADDR + VRING_AVAIL_OFF) & 0xffffffffu);
    regs->QueueDriverHigh= (uint32_t)((OC_RNG_HWRING_PADDR + VRING_AVAIL_OFF) >> 32);
    regs->QueueDeviceLow = (uint32_t)((OC_RNG_HWRING_PADDR + VRING_USED_OFF)  & 0xffffffffu);
    regs->QueueDeviceHigh= (uint32_t)((OC_RNG_HWRING_PADDR + VRING_USED_OFF)  >> 32);
    regs->QueueReady = 1;

    for (uint32_t i = 0; i < VRING_NUM; i++) {
        desc[i].addr  = OC_RNG_HWDATA_PADDR + (uint64_t)i * OC_RNG_BUF_SIZE;
        desc[i].len   = OC_RNG_BUF_SIZE;
        desc[i].flags = VRING_DESC_F_WRITE;   /* device writes entropy into it */
        desc[i].next  = 0;
        avail->ring[i] = (uint16_t)i;
    }
    avail->flags = 0;
    avail->idx = VRING_NUM;                   /* all 16 offered in one go */
    last_seen = 0;

    regs->Status = ST_ACK | ST_DRV | ST_FEATOK | ST_DRVOK;
    regs->QueueNotify = 0;
    kicked++;

    /* bounded poll: QEMU's rng-builtin completes immediately; the QEMU
     * device model lives in the HOST process, so this poll cannot deadlock
     * the vCPU even though nothing else is scheduled yet (boot order:
     * rng_driver priority 170 > vault 160). */
    for (uint32_t i = 0; used->idx != avail->idx && i < POLL_MAX; i++) {
        oc_mb();
    }
    if (used->idx != avail->idx) {
        fail("device did not fill the boot buffers");
        /* park what did complete; the vault's fail-closed DRBG decides */
    }
    drain_used();                             /* snapshot drain: descs get parked */

    oc_mb();
    pool->magic = OC_RNG_POOL_MAGIC;
    pool->ready = 1;
    oc_mb();

    oc_log("rng-drv", "booted: virtio-rng @%x (bus.1) irq=%u dev=4 vq=%u x %u B",
           (unsigned)(OC_RNG_REGS_PADDR + OC_RNG_REGS_OFF), OC_RNG_IRQ_GIC,
           VRING_NUM, OC_RNG_BUF_SIZE);
    oc_log("rng-drv", "entropy posted: %u B into pool (dropped %u B, kicks %u, parked %u, errors %u)",
           (unsigned)posted, (unsigned)pool->dropped, (unsigned)kicked,
           (unsigned)parked_n, (unsigned)pool->errors);
    /* pool is full: buffers stay parked until the vault drains >=4KB; the
     * refill notify (and each starvation re-kick) calls offer_parked() */
    microkit_notify(OC_RNG_CH_VAULT);         /* pre-init delivery (PORT_NOTES fact 4) */
}

void notified(microkit_channel ch) {
    if (ch == OC_RNG_CH_IRQ) {
        uint32_t isr = regs->InterruptStatus;     /* read: pending bits */
        if (isr & 0x3u) regs->InterruptACK = isr & 0x3u;
        microkit_irq_ack(ch);                     /* SDK 2.4.0 API */
        topup();
        return;
    }
    if (ch == OC_RNG_CH_VAULT) {
        topup();
        return;
    }
    /* no other channel exists */
}
