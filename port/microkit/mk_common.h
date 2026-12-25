/*
 * mk_common.h - shared declarations for the Ocasion Microkit port PDs.
 *
 * Shared memory regions are declared in ocasion.system and mapped into each
 * PD with <map ... setvar_vaddr="..."/>: the microkit tool rewrites the VALUE
 * of these uint64_t symbols with the mapping's virtual address at assembly
 * time (verified against SDK 2.4.0, example/setvar).
 *
 * Channel ids match the <end pd="..." id="..."> elements in ocasion.system:
 * broker sees its four leaf channels on ids 1..4; every leaf has exactly one
 * channel (to the broker) on id 0. That asymmetry is the structural isolation
 * story: leaves cannot address each other even in principle.
 */
#ifndef MK_COMMON_H
#define MK_COMMON_H

#ifdef oc_MICROKIT_SDK
#include <microkit.h>          /* real SDK header */
#else
#include "fake_microkit.h"     /* host typecheck stub (make microkit-sim) */
#endif
#include "ocasion.h"

/* broker-side channel ids (must match ocasion.system) */
#define MK_CH_APPD      1
#define MK_CH_VAULT     2
#define MK_CH_NETIN     3
#define MK_CH_DATAPLANE 4
#define MK_CH_TIMER     5   /* broker <-> timer_server (broker is the ppcall client) */
/* leaf side: every leaf has exactly one channel -> broker */
#define MK_CH_BROKER    0

/* ---- crash-containment plane (must match ocasion.system) ----------------
 * The four policy-plane leaf PDs (appd, vault, netin, dataplane) are
 * CHILDREN of the broker in the SDF: Microkit delivers their faults to the
 * broker's fault() entry point, whose restart policy lives in
 * src/core/crash.c (same module the host suite tests). The explicit child
 * ids in the SDF are the microkit_child values fault() receives - kept
 * equal to the broker-side channel ids 1..4 for mnemonic consistency. */
#define MK_CHILD_APPD      1u
#define MK_CHILD_VAULT     2u
#define MK_CHILD_NETIN     3u
#define MK_CHILD_DATAPLANE 4u
/* ---- Phase 6.1 (reserved): sDDF infrastructure PDs as broker children ----
 * These ids are reserved for nesting the sDDF infrastructure PDs (drivers,
 * serial plane, netcopy, nettap) inside the broker so their faults route to
 * fault() instead of the monitor. The SDF nesting itself is the remaining
 * step; the broker already handles this id range (immediate quarantine, since
 * re-priming hardware queues on restart is not yet implemented). */
#define MK_CHILD_ETH_DRIVER   5u
#define MK_CHILD_NETCOPY      6u
#define MK_CHILD_NETTAP       7u
#define MK_CHILD_TIMER_DRIVER 8u
#define MK_CHILD_TIMER_SERVER 9u
#define MK_CHILD_RNG_DRIVER  10u
#define MK_CHILD_UART_DRIVER 11u
#define MK_CHILD_SERIAL_VIRT 12u
#define MK_CHILD_SDDF_FIRST  MK_CHILD_ETH_DRIVER
#define MK_CHILD_SDDF_LAST   MK_CHILD_SERIAL_VIRT
/* every PD ELF's entry point (readelf -h, all nine PDs): microkit_pd_restart
 * targets this, crt0 there re-initialises the stack before init() runs. */
#define MK_PD_ENTRY        0x200000u

/* demo fault trigger: a UDP datagram whose payload is exactly this string
 * crashes the appd PD on purpose (the Microkit analog of the prototype's
 * OCASION_FAULT injection points) so the broker's restart policy can be
 * demonstrated live - scripts/crash_demo.sh, PORT_NOTES §11. */
#define MK_CRASH_TRIGGER   "OCFAULT"

/* ---- timer plane channel ids (must match ocasion.system) ----------------
 * timer_driver: ch0 = generic-timer IRQ notification (SDF <irq id="0">),
 *               ch1 = timer server (ppcall callee)
 * timer_server: ch0 = broker (ppcall callee, tick notifier),
 *               ch1 = timer driver (ppcall caller)                      */
#define MK_TMR_CH_IRQ    0u
#define MK_TMR_CH_DRV    1u
#define MK_TSR_CH_BROKER 0u
#define MK_TSR_CH_DRV    1u

/* ---- entropy plane channel ids (must match ocasion.system) --------------
 * rng_driver: ch0 = virtio-rng IRQ notification (SDF <irq id="0">),
 *             ch1 = vault (notify both ways: refill request / filled)
 * vault:      ch0 = broker (policy plane), ch1 = rng_driver (entropy)
 * The vault keeps exactly ONE policy-plane channel (the broker, unchanged);
 * its entropy channel is the hardware plane, mirroring how netin owns an
 * extra pair of channels to eth_driver.                                   */
#define MK_RNG_CH_IRQ    0u
#define MK_RNG_CH_VAULT  1u
#define MK_VLT_CH_BROKER 0u
#define MK_VLT_CH_RNG    1u

/* broker <-> timer_server ppcall labels
 * REGISTER: MR0=period_ms; reply MR0=status, MR1=now_ms at registration
 * GET_TIME: no MRs;       reply MR0=now_ms, MR1/MR2=counter lo/hi        */
#define MK_TLBL_REGISTER 1u
#define MK_TLBL_GET_TIME 2u
/* timer_server <-> timer_driver ppcall labels
 * SET_DEADLINE: MR0/MR1 = absolute counter ticks (lo/hi); reply MR0=status
 * GET_TIME:     no MRs; reply MR0/MR1 = counter ticks lo/hi             */
#define MK_DLBL_SET_DEADLINE 1u
#define MK_DLBL_GET_TIME     2u

#define MK_TMR_ST_OK   0u
#define MK_TMR_ST_ERR  1u

/* Region base symbols. The microkit tool patches their *stored value* to the
 * mapped virtual address. broker defines/appa/vault/netin/dp; leaves define
 * only oc_reg_broker (each PD is linked separately). */
extern uint64_t oc_reg_appd;
extern uint64_t oc_reg_vault;
extern uint64_t oc_reg_netin;
extern uint64_t oc_reg_dp;
extern uint64_t oc_reg_broker;
extern uint64_t oc_reg_rng;   /* entropy pool (vault + rng_driver both map it) */

/*
 * Per-pair shared region layout. The oc_channel rings carry the 4KB bounce
 * pages (same geometry as the Linux prototype); `stage` is the ppcall
 * payload buffer for vault ops (payloads do not fit in 120 message
 * registers, so they ride the shared region instead).
 */
typedef struct mk_region {
    oc_channel up;      /* leaf -> broker */
    oc_channel down;    /* broker -> leaf */
    _Alignas(OC_PAGE_SIZE) uint8_t stage[8192];
} mk_region;

_Static_assert(sizeof(oc_channel) == 0x21000, "ring+pages must be 0x21000");
_Static_assert(sizeof(mk_region) <= 0x44000, "mk_region must fit region 0x44000");

static inline mk_region *mk_region_of(uint64_t vaddr) {
    return (mk_region *)(uintptr_t)vaddr;
}

/* ---- ppcall protocol (appd <-> broker <-> vault) ------------------------
 * msginfo label carries the request label:
 *   MK_LBL_PING     - no MRs; broker answers after policy check
 *   MK_LBL_VAULT_OP - MR0=op, MR1..4=fields[0..3], MR5=payload len in stage
 * Reply MRs (count 4):
 *   MR0 = status, MR1 = detail, MR2 = reply payload len (in stage), MR3 = aux
 *   MK_ST_OK   (0): detail = op-specific (key id / validity)
 *   MK_ST_ERR  (1): detail = -(oc_vault_op rc) i.e. positive OC_ERR_*
 *   MK_ST_DENY (2): detail = oc_verdict, aux = matched rule id
 *   MK_ST_BAD  (3): protocol violation (spoofed/unknown label)
 */
#define MK_MR_OP       0
#define MK_MR_F0       1
#define MK_MR_F1       2
#define MK_MR_F2       3
#define MK_MR_F3       4
#define MK_MR_LEN      5
#define MK_MR_STATUS   0
#define MK_MR_DETAIL   1
#define MK_MR_RLEN     2
#define MK_MR_AUX      3
#define MK_MRS_REQ     6
#define MK_MRS_RSP     4

#define MK_ST_OK   0u
#define MK_ST_ERR  1u
#define MK_ST_DENY 2u
#define MK_ST_BAD  3u

/* request labels */
#define MK_LBL_PING     1u
#define MK_LBL_VAULT_OP 2u
#define MK_LBL_ERR      0u

/* ---- bounded heap stats (mk_libc.c, only compiled into the vault PD) ---- */
size_t mk_heap_size(void);      /* fixed pool size in bytes */
size_t mk_heap_used(void);      /* bytes currently allocated */
size_t mk_heap_used_max(void);  /* high-water mark (honesty-ledger metric) */

#endif /* MK_COMMON_H */
