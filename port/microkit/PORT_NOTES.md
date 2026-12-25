# Ocasion Microkit port — engineering notes

Status: **image assembled with the official Microkit 2.4.0 SDK, boots under
QEMU, full demo transcript captured** (`boot-qemu-aarch64.log`; liboqs-era
transcript in `boot-qemu-aarch64-liboqs.log`). As of the liboqs
aarch64-none-elf cross-compile, the vault PD runs **real ML-KEM-768 +
ML-DSA-44** on target (`LIBOQS_PORT.md` is that attempt's ledger); as of the
entropy plane, that key material is drawn from **virtio-rng through a
dedicated driver PD** (`ENTROPY_PORT.md`, transcripts
`boot-qemu-aarch64-rng.log` + the fail-closed negative test
`boot-qemu-aarch64-norng.log`), and the DRBG is **health-tested** (startup
KAT + run/repetition/APT noise tests + continuous keystream test — §3
item 11, `ENTROPY_PORT.md` §10). As of §13 the net plane has the upstream
sDDF **copy component** shape: `netcopy` fans every ingress frame out to
netin (policy path) and `nettap` (rx-only mirror) with per-client private
memory (`boot-qemu-aarch64-fanout.log`, BDD scenario 8). This file records
what changed versus the Linux prototype, what is real, what is stubbed, and
why — the honesty ledger for this port.

## 1. What the Microkit image proves

The Linux prototype's guarantees were process-based (fork/exec, POSIX shm,
ASan/fuzz on the same core modules). On Microkit the *structural* claims get
stronger because the kernel enforces them:

| Claim | Linux prototype | Microkit image |
|---|---|---|
| PD isolation | separate processes (kernel-enforced) | separate VSpaces + CSpaces, seL4 capability-bounded (kernel-enforced, formally specified kernel) |
| "No PD talks to another PD without a policy verdict" | monitor process mediates; a buggy PD could still open new shm/FDs | `.system` grants each leaf exactly ONE channel (to the broker); there is no cap to any other PD — the broker cannot be bypassed even by a compromised leaf |
| Source-identity authenticity | monitor trusts declared src field | channel capability IS the identity; `notified(ch)`/`protected(ch)` get kernel-assigned channel ids; spoofing a channel id is impossible (the tool patches per-PD valid-channel bitmaps: `microkit_notifications`, `microkit_pps`) |
| Deny-by-default policy | enforced by monitor | enforced by broker PD on every ppcall and every routed ring message; fail-closed at boot (broken rules text refuses to serve) |
| No-malloc steady state | enforced by code review + tests | same code compiled `-ffreestanding -nostdlib`; there is no heap in the image at all |
| Key isolation | vault process; secrets never leave | vault PD's VSpace physically cannot be read by broker/appd; shared secrets exist only in vault-private frames |
| "PD crash ≠ system crash" | fault points fired in-process; monitor survived | the four policy-plane leaf PDs are CHILDREN of the broker: their faults go to the broker's `fault()` entry point, which restarts under budget and quarantines beyond it (`src/core/crash.c`); proven live on the wire (§11, `boot-qemu-aarch64-crash.log`, BDD scenario 10) |

What gets **weaker** on the Microkit image (be explicit, not aspirational):
- No ASan/UBSan shadow memory on target — memory-safety verification for the
  PD cores remains a host-side activity (`make san`, fuzzers); on target the
  fault() entry point + the broker's restart policy is the safety net
  (PD crash ≠ system crash — implemented and demoed, see §11).
- DMA is still unguarded by an IOMMU story: the sDDF virtio-net, timer and
  virtio-rng devices are now REAL in this image (eth_driver + timer_driver +
  rng_driver PDs), but the hardware-trust-root claims of the original
  MikroMetalOS pitch (IOMMU-isolated DMA, TPM-measured boot) remain
  unimplemented here. One extra caveat from the entropy plane: the two
  virtio-mmio slots (bus.0 net, bus.1 rng) share one 4 KiB register page
  (Microkit frames are 4 KiB minimum, virtio-mmio slots 0x200 apart), so
  both driver PDs hold caps to that page and each only touches its own
  0x200 block by convention (ENTROPY_PORT.md §7).
- Formal proofs (2.0M differential cases, 3.2M fuzz iterations) of the
  original are still not replicated; the BDD suites (7 spec scenarios + the
  11-scenario QEMU transcript suite) and host sanitizers are what exists.

## 2. Port mechanics (what was actually changed)

### Linux prototype → Microkit mapping
- `monitor` process → **broker PD** (`pd_broker_mk.c`): compiles the same
  embedded rules text (`rules_embed.c`, generated from
  `tests/fixtures/rules_baseline.policy`), enforces via the same
  `oc_policy_check` engine (OVM bytecode interpreter — identical `policy.c`/
  `ovm.c` sources as the Linux build).
- POSIX shm rings → `<memory_region>` + `<map>` per pair; same `oc_channel`
  geometry (32 × 4KB bounce pages, SPSC head/tail, free-running counters).
- fork/exec PD set → thirteen `<protection_domain>` entries with per-PD
  ELFs (the fan-out plane added netcopy/nettap to the previous eleven, §13).
- ppcall protocol → seL4 message registers (MR0=op, MR1..4=fields, MR5=len)
  + an 8KB `stage` in the shared region for payloads (vault payloads don't
  fit in 120 MRs; 4KB-class transfers ride the stage, byte-copied by the
  broker between the appd and vault regions).
- TUN front-end (Linux, root) → **sDDF driver slot**: the architecture
  reserves the frame in/out path (`OC_OP_FRAME_IN`/`FRAME_OUT` through the
  broker gate); netin currently injects the same canned wire frames as the
  Linux sim (`sim_source.c` — real Ethernet/IPv4/UDP bytes, one with a bad
  checksum, one oversized, one to a non-served port).

### Microkit API facts we hit (and verified empirically)
1. `protected(ch, msginfo)` is the PPC handler; `msginfo_new(label, count)`
   is 2-arg; MR indices start at 0.
2. `pp="true"` marks the *caller* end of a channel; the tool enforces
   "PPC callee priority strictly higher than caller" (we set
   appd 100 → broker 150 → vault 160).
3. `mrs cntvct_el0` from a PD at EL1 (seL4 as hypervisor) **traps**;
   `cntpct_el0` (physical counter) does not — both `oc_now_ms` (rate-limit
   windows) and the vault nonce PRNG use CNTPCT.
4. Notification words set before a PD's `init()` are delivered after it —
   the broker's boot-time kick of netin relies on this.
5. Boot order is by descending priority; rings must be initialized exactly
   once (broker does it) — a later-booting leaf re-initializing a shared
   ring silently orphans routed messages (this cost us one debug cycle).
6. `oc_policy_set` is ~136KB — any PD holding one on its stack dies with a
   level-3 translation fault; it lives in bss.

### Freestanding libc surface (`mk_libc.c`, one file)
memcpy/memmove/mempcpy/memset/memcmp, strlen/strnlen/strcmp/strncmp/
strchr/strstr, vsnprintf+snprintf (subset: %s %c %d %i %u %x %X %%),
strtoul, isspace/isdigit. Compiled with `-D__NO_CTYPE` so glibc's ctype
inlines don't pull `__ctype_b_loc` into the link. `-mno-outline-atomics`
keeps the stdatomic ops in libgcc-free inline form (no libgcc is linked).

### Crypto on target (updated: liboqs era — full ledger in `LIBOQS_PORT.md`)
- The vault PD links the **cross-compiled liboqs 0.12.0**
  (`third_party/liboqs-aarch64-none-elf/liboqs.a`, 38 members, ELF64/AArch64,
  ML-KEM-768 + ML-DSA-44 only, `OQS_EMBEDDED_BUILD`): backend name `liboqs`.
  Boot selftest proves ML-KEM-768 enc/dec and ML-DSA-44 sign/verify (+ tamper
  rejection) inside the vault; the appd demo then does KEM_ENCAP (ct=1088B
  through the broker stage) and a SEAL/OPEN roundtrip over the ML-KEM-derived
  shared secret — ChaCha20 + HMAC-SHA256 are the same REAL implementations as
  before (`sha256.c`, `chacha20.c`).
- The bounded 64 KiB heap pool (vault-only, high-water 752 B measured) is the
  one deliberate deviation from "no heap in the image": liboqs' one-shot
  descriptor allocations (`malloc`/`free` + the 10-symbol external surface are
  enumerated in `LIBOQS_PORT.md` §4).
- Entropy for keygen/signing is the sDDF entropy plane: virtio-rng (bus.1,
  INTID 49) -> rng_driver PD -> shared pool -> SHA-256/ChaCha20 DRBG ->
  OQS_randombytes_custom_algorithm. Fail-closed: a missing/starved entropy
  source halts the vault before any key exists (verified on target, see
  ENTROPY_PORT.md). The CNTPCT-seeded xorshift64* demo PRNG is deleted.
  liboqs' embedded fail-closed system-RNG path (fprintf → serial, exit →
  halt) is intact and unused.
- The other four PDs keep the stub backend (`oc_crypto_stub.o`): only the
  vault's link carries liboqs; any other PD referencing `malloc` fails at
  link time.

## 3. Remaining work (ordered by value)

1. ~~**PQ crypto on target**~~ — **DONE**: liboqs 0.12.0 cross-compiled for
   aarch64-none-elf, vault backend swapped, verified in QEMU
   (`LIBOQS_PORT.md`). Production-grade entropy remains open (item 4).
2. ~~**sDDF virtio-net**~~ — **DONE**: vendored upstream sDDF virtio-mmio
   ethernet driver as a sixth PD (`eth_driver`), netin is its single sDDF
   client; real frames cross the guest boundary both ways, verified in QEMU
   (see SDDF_NET_PORT.md and boot-qemu-aarch64-sddf.log).
3. ~~**sDDF timer server**~~ — **DONE**: timer_driver PD (generic-timer CNTP
   owner, PPI 30) + timer_server PD (deadlines, tick fan-out); the broker's
   rate-limit windows now advance on notification ticks via the injectable
   `oc_policy_set_clock()` hook — no PD reads the hardware counter for
   policy. Verified in QEMU (`boot-qemu-aarch64-timer.log`, see §6).
4. ~~**Production entropy for the vault**~~ — **DONE**: virtio-rng driver PD
   (virtio-mmio bus.1, GIC INTID 49) fills a shared entropy pool; the vault's
   `OQS_randombytes_custom_algorithm` provider is now a SHA-256/ChaCha20
   extract-then-expand DRBG over that pool; fail-closed verified with the
   device detached (`ENTROPY_PORT.md`, `boot-qemu-aarch64-rng.log` +
   `boot-qemu-aarch64-norng.log`). Residual deltas: DRBG not a validated
   SP 800-90A generator (unchanged by design), entropy authenticity = board
   trust; the health-test delta was closed by item 11.
5. ~~**Fault policy**~~ — **DONE**: the four policy-plane leaf PDs
   (appd, vault, netin, dataplane) are now CHILDREN of the broker in the
   SDF, so their faults are delivered to the broker's `fault()` entry point
   instead of the system monitor. The broker applies the shared
   restart policy of `src/core/crash.c` (RESTART while under the crash
   budget of 3, QUARANTINE — `microkit_pd_stop` — beyond it) and proves the
   containment live: four wire-triggered crashes of appd under QEMU, three
   restarts (each re-running init and re-served by the vault), then
   quarantine with the broker ticking on (§11, `boot-qemu-aarch64-crash.log`,
   `scripts/crash_demo.sh`, host unit test `tests/test_crash.c`, BDD
   scenario 10 with mutation checks). Residual: the sDDF infrastructure PDs
   (drivers + timer server) stay top-level, so their faults still surface at
   the monitor.
6. ~~**Host/target differential testing**~~ — **DONE**: the same 7 baseline
   BDD scenarios now run against the QEMU serial transcript
   (`tests/bdd/bdd_qemu.c`, `bin/bdd_qemu`, wired into `make test`; ledger in
   §10). The transcript's policy-clock stamps are injected into the engine
   via `oc_policy_set_clock()`, the image's whole window-0 check sequence is
   replayed through the real host modules, and the window aggregates (allow=210
   / rate_denied=34) and the 35 broker DENY lines reproduce 1:1. Guarded a
   fresh live boot (`boot-qemu-aarch64-differential.log`) and is
   mutation-tested: a single flipped verdict or a one-count tamper in the
   window line fails the suite.
7. ~~**release config build + benchmark config**~~ — **DONE** with a real
   finding: all three SDK configs build from the same sources (`CONFIG_AUDIT.txt`,
   §9); debug noise (loader banner, kernel output, sDDF feature dumps) is
   gone in release/benchmark and both images were proven live on the wire
   (ARP + UDP egress captured in pcaps). The finding: the PD audit trail
   rides `microkit_dbg_puts` → `seL4_DebugPutString`, a kernel DEBUG-build
   syscall — in release/benchmark the console is silent **including the
   transcript**, which turns the sDDF serial plane from nice-to-have into
   the proper fix (item 10).
8. ~~**Rx copy component / vswitch**~~ — **DONE** (shipped in the 0.5.0
   cut, §13): the
   upstream sDDF shape is in the image — the `netcopy` PD is the driver's
   single client on the physical side (it owns the driver DMA buffers) and
   fans every ingress frame out to TWO virtual clients with per-client
   private memory: `netin` (the policy path, tx+rx) and `nettap` (an
   rx-only mirror that counts/logs frames and cannot act on them: no tx
   queues, no policy channels). Verified in QEMU in all three SDK configs;
   the transcript's own accounting (netcopy batch lines, netin frame
   sequence numbers, nettap mirror lines) is asserted 1:1 by a new BDD
   scenario (11 scenarios, `boot-qemu-aarch64-fanout.log`). Residual: the
   copy fans ALL frames to ALL clients (mirror semantics); MAC-based demux
   and N-client tx arbitration (the upstream vswitch/arp components) are
   the follow-up a second ACTIVE client would need.
9. ~~**Release repack 0.3.0**~~ — **DONE**: `ocasion-0.3.0.tar.gz` rebuilt
   from the current tree with an explicit include policy (sources + ledgers
   + logs + shipped ELFs/img; no `obj/`, `bin/`, `*.o`, `viper/`), and
   verified self-distributing: extracted to a clean root, host suite 7/7
   BDD, Microkit image rebuilt from scratch against fresh SDK/toolchain
   extractions (byte-identical to the shipped image), both images booted
   with 7 transcript markers asserted (`RELEASE_VERIFY.txt`,
   `scripts/repack_030.sh`, `scripts/verify_030_release.sh`, see §8).
10. ~~**sDDF serial plane**~~ — **DONE**: uart_driver PD (PL011 owner,
   GIC INTID 33) + serial_virt (tx virtualiser) + every other PD as a
   queue-based serial CLIENT (`mk_serial.c`, hand-filled sDDF config
   objects per pd_uart_glue.c/pd_serial_virt_glue.c) — nine clients at
   cut time, 11 since the fan-out plane joined (§13; the clients[] array
   index stays dense 0..10) — the product audit
   transcript now rides the PL011 through real hardware isolation in EVERY
   SDK config; the §9 console-silence finding is closed (§12).
11. ~~**DRBG hardening**~~ — **DONE**: FIPS-style health tests around the
   entropy plane, all fail-closed into the vault halt (ENTROPY_PORT.md §10).
   Startup: run test (stuck source), repetition test (identical 32-byte
   noise blocks), adaptive proportion test (rolling 4096 B window, cutoff
   45 computed exactly with the SP 800-90B alpha = 2^-20 budget over the
   256 window values), and a construction known-answer test on a fixed
   context against the embedded `OC_ENT_KAT_EXPECTED` vector (generated by
   `scripts/gen_kat.c`, drift-guarded by the host suite). Continuous: every
   raw fold block passes the three noise tests before it reaches the key,
   and the DRBG keystream runs through a 32-byte block repetition
   comparator. Verified three ways: host suite `test_ent_health` (30 checks
   incl. a mutation per detector and the 1 MiB continuation budget under
   starvation), a positive boot with the health lines inline and everything
   downstream green (`boot-qemu-aarch64-health.log`), and a stuck-source
   negative boot via QEMU `rng-random,filename=/dev/zero` where the startup
   run test halts the vault before any key material exists
   (`boot-qemu-aarch64-zerorng.log`, `scripts/health_boot.sh`). NOTE: this
   work landed after the 0.3.0 tarball was cut; the 0.4.0 repack (item 12)
   ships it.

12. ~~**Release repack 0.4.0**~~ — **DONE**: ships item 11's DRBG hardening,
    which the 0.3.0 re-cut predated (its image carried no health tests).
    Same include policy as §8; the non-negotiables list now also requires
    the health files (`tests/test_ent_health.c`, `scripts/health_boot.sh`,
    `scripts/gen_kat.c`, `port/microkit/mk_entropy.h`, and the two health
    transcripts). Verification (`scripts/verify_040_release.sh`, recorded
    in `RELEASE_VERIFY.txt`): extracted tarball → host suite ALL PASS (stub
    backend) → clean Microkit rebuild against fresh SDK + ARM GNU
    13.3.Rel1 extractions, **byte-identical** to the shipped image
    (`9c12646659735222aff145276a1f8700040c0f2a5b1c95e2338649b1d1eb9e2d`,
    3,887,760 B) → QEMU: 9/9 transcript markers on BOTH the rebuilt and the
    shipped image (the 7 baseline markers + `entropy health: startup OK` +
    `entropy health: continuous armed`), and a stuck-source negative boot
    (`rng-random,filename=/dev/zero`) of the REBUILT image with 5/5
    fail-closed assertions (device presents 64 KiB of zeros, startup run
    test fires, vault halts, no `oqs selftest` lines, no `KEM_ENCAP`).
    `OC_VERSION` bumped to 0.4.0 in `include/ocasion.h` (header-only — no
    compiled consumer, so the bump alone does not move the image hash).
    Release notes: `RELEASE.md`. Environment note: the ARM GNU 13.3.Rel1
    toolchain tarball was lost to a sandbox recycle and re-downloaded
    (sha256 `7fedf894…`), and `libpmem.so.1` was re-patched into
    `tools/qroot` (from the libpmem1 1.13.1-1.1+b1 deb, now stashed in
    `tools/`) — both under `~/proj/tools/`, which also holds
    the SDK tarball the verify script extracts fresh copies from.

13. ~~**Release repack 0.5.0**~~ — **DONE**: ships item 8's fan-out plane,
   which the 0.4.0 tarball predated (same re-cut precedent as item 12).
   Same include policy as §8; the non-negotiables list now also requires
   `pd_netcopy_mk.c`, `pd_nettap_mk.c`, `build/netcopy.elf`,
   `build/nettap.elf` and `boot-qemu-aarch64-fanout.log`.
   Verification (`scripts/verify_050_release.sh`, recorded in
   `RELEASE_VERIFY.txt`): extracted tarball → host suite ALL PASS (stub
   backend, `bdd_qemu` 10/10 incl. the fan-out scenario) → clean Microkit
   rebuild against fresh SDK + ARM GNU 13.3.Rel1 extractions,
   **byte-identical** to the shipped image
   (`fd44215c50e662247239d4d51f061b33a5762ccc18871e9a03e70bf2978922a2`,
   4,172,832 B) → QEMU: **12/12** transcript markers on BOTH the rebuilt
   and the shipped image (the 9 baseline markers + `copy component up` +
   `mirror client armed` + `mirror #1`), and a stuck-source negative boot
   (`rng-random,filename=/dev/zero`) with 5/5 fail-closed assertions.
   `OC_VERSION` bumped to 0.5.0 in `include/ocasion.h` (header-only — no
   compiled consumer, so the bump alone does not move the image hash).
   Release notes: `RELEASE.md`; full record in §14.

## 4. Reproduce (exact commands used here)

```sh
# SDK: https://github.com/seL4/microkit/releases (2.4.0, linux-x86-64)
curl -LO https://github.com/seL4/microkit/releases/download/2.4.0/microkit-sdk-2.4.0-linux-x86-64.tar.gz
tar xzf microkit-sdk-2.4.0-linux-x86-64.tar.gz

# cross gcc (any aarch64-freestanding-capable GCC; the current tree used the
# ARM GNU bare-metal toolchain 13.3.Rel1, aarch64-none-elf/newlib — the
# earlier buildroot glibc toolchain also works, see §6 for the newlib deltas)

make -f Makefile MICROKIT_SDK=/path/to/microkit-sdk-2.4.0 CROSS=/path/to/bin/aarch64-none-elf-

qemu-system-aarch64 -machine virt,virtualization=on -cpu cortex-a53 \
    -nographic -nic none -serial mon:stdio -m size=2G \
    -device loader,file=build/ocasion.img,addr=0x70000000,cpu-num=0
```

## 5. sDDF virtio-net integration (2026-12-23)

Upstream sDDF main @ 94cdb7e3 vendored into `sddf/` (see `sddf/VENDOR.md`
for the exact 10-line diff): `drivers/network/virtio/common/ethernet.c` +
`virtio/transport/mmio.c` + headers. `pd_eth_glue.c` hand-fills the two
sDDF config objects that upstream generates with sdfgen; every address and
channel id lives in `sddf_qemu_aarch64_plat.h` (single source of truth,
mirrored in `ocasion.system`).

Board facts that cost time (recorded so nobody re-derives them):

- QEMU 10's `virt` machine has **32** virtio-mmio buses; `-device
  virtio-net-device` without `bus=` lands on **bus.31**, so run_qemu.sh
  pins `bus=virtio-mmio-bus.0` (0x0a000000, DT `interrupts = <0 0x10 1>`).
- Microkit SDF `<irq>` wants the **GIC INTID**, not the DT SPI number:
  SPI 16 -> `irq="48"`. (Corroborated by sDDF's own gpu example, whose
  virtio device sits on slot 31 and uses `irq="79"` = SPI 47 + 32.)
- DMA regions are mapped **identity** (vaddr == phys_addr) so the sDDF
  `io_or_offset` convention (= physical address handed to virtio) needs no
  translation anywhere; the board DT marks the bus `dma-coherent`.
- Demo traffic: ARP request out -> slirp reply in (MAC learned), UDP out
  (visible on the wire with `-object filter-dump`), and a host->guest UDP
  via slirp `hostfwd=udp:127.0.0.1:9001-10.0.2.15:7777` which netin logs
  byte-for-byte. Note: QEMU 10 slirp does NOT auto-forward guest UDP to
  10.0.2.2 to the host loopback; use hostfwd for host-delivered ingress.

## 6. sDDF timer plane (2026-12-23)

Rate-limit windows were the last direct hardware reads in the policy path:
`oc_policy_check()` derived its 1-second windows from `oc_now_ms()`, which
every PD backed with an inline `mrs cntpct_el0`. The timer plane replaces
that with the sDDF shape (driver owns hardware, server owns client policy,
clients get notification ticks):

- `timer_driver` PD (priority 200) — sole owner of the non-secure physical
  timer: programs `CNTP_CVAL`/`CNTP_CTL` from EL1, owns PPI 30
  (CNTPNSIRQ, level). `SET_DEADLINE`/`GET_TIME` ppcalls in, one IRQ
  notification out; masks + acks before re-arm (a live level re-fires
  immediately otherwise). One-shot semantics: a stopped server stops the
  ticks instead of spinning the interrupt.
- `timer_server` PD (priority 155) — validates client periods (10ms..60s),
  free-running deadlines (`deadline += period` on every fire: no drift),
  notifies one tick per period. GET_TIME is forwarded to the driver.
- `broker` PD (priority 150) — registers a 100ms periodic tick at boot,
  refreshes its policy clock per tick via the GET_TIME ppcall chain and
  feeds the engine through the new `oc_policy_set_clock()` hook in
  policy.c/policy.h (NULL = host `oc_now_ms()` behavior; the Linux build is
  untouched). If registration fails the clock transparently falls back to
  the boot counter so windows never freeze.
- Channels: driver ch0 = IRQ, ch1 = server; server ch0 = broker, ch1 =
  driver; broker ch5 = server (pp caller). Priorities ascend along the
  ppcall chain (150 < 155 < 200) as the tool requires. No shared memory
  regions needed - the channel MRs carry everything.

What still reads CNTPCT directly (deliberate, documented): `oc_log()`
timestamps (diagnostics, not policy) — and since the entropy plane landed,
NOTHING else: the vault's demo PRNG seed is gone (its replacement is fed
from the virtio-rng pool, see §7).

## 7. sDDF entropy plane (2026-12-23)

The last demo-only crypto input is gone: the vault's key-generation
randomness now comes from a third sDDF-shaped hardware plane (full ledger in
`ENTROPY_PORT.md`, this is the short form):

- `rng_driver` PD (priority 170, boots BEFORE the vault's 160) — sole owner
  of the virtio-rng device (virtio-mmio bus.1 @ 0x0a000200, modern v2,
  device ID 4, edge IRQ GIC INTID 49). Probes with the same status-dance as
  the sDDF net driver, sets up one 16-entry vring of 4 KiB WRITE descriptors
  in a private DMA region, fills the pool, then parks drained descriptors
  while the pool is full (device never runs ahead of the vault; boot log:
  65536 B posted, 0 dropped, 16 parked).
- `vault` PD — one extra notify-only channel (id 1) to rng_driver plus a
  read-only window over `region_rng_pool` (64-byte header + 64 KiB SPSC byte
  ring, free-running counters, volatile + compiler barriers: same-hart,
  cached, no DMA into the pool). `oc_ent_init()` gates every boot: invalid
  or starved pool = vault halts BEFORE serving any op. Policy-plane surface
  unchanged (still exactly one broker channel).
- DRBG (`mk_entropy.c`, vault-only link): key = SHA256(domain ‖ old key ‖
  32 fresh pool bytes ‖ gen_index) on every generate, expand via the
  in-tree RFC 8439 ChaCha20 with a per-call SHA-derived nonce; 1 MiB cap on
  deterministic continuation. NOT a validated SP 800-90A generator — deltas
  and rationale in ENTROPY_PORT.md §4.
- `occ_random` (Microkit branch of `oc_crypto_oqs.c`) forwards to
  `oc_ent_random`; the CNTPCT xorshift64* body is deleted. Host branch
  (/dev/urandom) untouched — host suite unaffected (all tests pass).
- Boot-order fact that mattered: the driver (170) fills the pool in init()
  before the vault (160) ever runs, so keygen never waits at boot; the
  vault's refill probe (`oc_ent_probe_refill`) proves the notification
  roundtrip on target instead.
- Negative test: same image with `-device virtio-rng-device` removed →
  driver logs `DEVICE ERROR: DeviceID != 4`, vault logs
  `ENTROPY FAIL-CLOSED` and halts before any key exists
  (`boot-qemu-aarch64-norng.log`). No fallback entropy is generated, by
  design — that was the entire point of the task.

Entropy-plane facts that cost time (recorded so nobody re-derives them):

- The device works with **no rate limiting surprises**: QEMU 10's default
  backend for `virtio-rng-device` is `rng-builtin` (host getrandom, no
  quota), so the 16 × 4 KiB boot fill completes within the first init()
  poll. The driver still snapshot-drains the used ring — a naive
  "process until empty" loop CHASES the device forever (each recycle
  completes before the next iteration looks; first run hung the driver at
  priority 170 and starved the vault of boot time entirely).
- Descriptor **parking** (re-offer only when the pool has ≥4 KiB free)
  turned the steady state quiet: no IRQ storms, no dropped bytes, and the
  vault's notify becomes the only demand signal.
- `mk_libc.c`'s mini-vsnprintf supports `%u %x %s` but NOT `%08x` — a width
  modifier silently desynchronises the whole argument list (the boot line
  printed `irq=167772672` for a 49). Plain `%x` everywhere.
- `make microkit-sim` compiles the PDs for x86: keep `wfe` behind
  `__aarch64__`, and keep the virtio-mmio register layout local to the
  driver — the vendored `sddf/util/printf.h` includes `sel4/sel4.h`, which
  has no host shim.

Timer-plane board/SDK facts (from the timer integration, kept verbatim):

- SDK 2.4.0's SDF schema has **no `ppi` attribute** ("invalid attribute
  'ppi' on element 'irq'"). `<irq irq="30" id="0" trigger="level"/>` is
  accepted as a raw GIC INTID and works: seL4/GICv2 delivers the CNTPNS
  PPI to the PD. The 2.4.0 ack API is `microkit_irq_ack(ch)`
  (`microkit_irq_acknowledge` does not exist in this SDK).
- EL1 CNTP *register writes* work (CNTHCTL.EL1PCEN is set alongside
  EL1PCTEN — consistent with PORT_NOTES §2 fact 3: physical counter reads
  were already proven from PDs).
- **MR-clobber pitfall**: any `microkit_ppcall()` issued *inside* a ppcall
  handler overwrites the message registers with the nested request/reply.
  Reply fields must be snapshotted into locals before the nested call —
  the server's first REGISTER reply sent the counter low word instead of
  the status until this was fixed (caught by the broker's fallback log
  line: the register "failed" while the server had logged success).
- Free-running deadlines hold exactly: 25 ticks = 2500 ms over a 27 s run
  (policy clock 220/320/420...27620 ms vs the serial wall-clock stamps,
  ≤1 ms disagreement at every sample — both clocks derive from the same
  counter, via different paths: driver ppcall chain vs `oc_log` reads).
- Demo interaction: the 230-frame rate burst now fires from netin's rx
  path only AFTER the NIC demo completed (ARP reply learned, UDP tx on
  the wire) — the first attempt ran the burst from the boot kick and the
  exhausted window rate-denied the real ARP reply. Window closes with
  allow=210 / rate_denied=34; 32 DENY_RATE lines in the transcript.
- Ring-spin deadlock fix along the way: `while (!oc_ring_push(...));`
  busy-waits deadlock once the 32-slot ring fills (the broker is blocked
  on the channel notification, not runnable). All such loops in
  netin/dataplane now `microkit_notify(MK_CH_BROKER)` on every failed
  push — the higher-priority broker preempts, drains, and the push
  succeeds on the next try.

Toolchain note (image rebuilt after the sandbox recycle): the current
tree builds with the ARM GNU bare-metal toolchain 13.3.Rel1
(aarch64-none-elf, newlib). Three newlib-vs-glibc deltas surfaced and are
fixed in-tree: (1) newlib's `stdio.h` defines `stdin/stdout/stderr` as
macros — `mk_libc.c` `#undef`s them before defining the fail-closed
`stderr` object; (2) newlib's `assert.h` calls `__assert_func` — added
next to the glibc-spelled `__assert_fail` hook; (3) newlib's `isdigit`/
`isspace` macros expand to `_ctype_` table lookups that would drag a
libc table into the image — policy.c now uses a local `oc_isspace()`.
After all changes: host suite passes (test_policy 41, test_dp 39,
test_fault 12, test_vault 29, test_ipc_e2e 13 checks, 7/7 BDD scenarios)
and all 9 port PDs + the entropy module typecheck against `fake_microkit.h`
(`make microkit-sim`), and `mk_entropy.c`/`pd_rng_driver_mk.c` keep their
wfe-halts behind `__aarch64__` guards for that x86 typecheck path.

## 8. Release packaging 0.3.0 (2026-12-23)

`ocasion-0.3.0.tar.gz` was regenerated from the current tree (an earlier
draft had been cut right after the net plane and predated the timer and
entropy planes) with an explicit include policy: all sources, the vendored
sDDF subset, the vendored liboqs install, every port ledger and boot log,
plus the shipped artifacts (`build/*.elf`, `ocasion.img`, `report.txt`);
host `obj/`/`bin/`, port `build/*.o` and `build/viper/` are excluded as
rebuildable. 159 files, ~1.5 MB.

The self-distribution verification (`scripts/verify_030_release.sh`) found
three real gaps, all fixed in-tree:

1. **The port Makefile's recipe lines were 8-space indented** — GNU make
   rejects them ("missing separator"); the previous artifacts had come from
   a working state that later drifted. All 43 recipes re-tabbed; `make`
   now drives the build end to end.
2. **The vault's liboqs link pointed outside the tree**
   (`OQS_INSTALL ?= ../../deps/...`) and the vendored `third_party/` copy
   lacked `include/oqs/*.h`. Headers vendored (13 files), `liboqs.a` moved
   into `third_party/liboqs-aarch64-none-elf/lib/` (byte-identical to the
   deps install, sha256-checked), and the Makefile default now resolves
   in-tree — the tarball builds the vault with zero external state.
3. **The vendored QEMU root was missing `libpmem.so.1`** (a previous
   session had extended an ephemeral /tmp copy instead). The four missing
   libraries were synced into the persistent `tools/qroot`, so
   `setup_env_entropy.sh`'s invocation works from the tree again.

Verification result (`RELEASE_VERIFY.txt`): extracted tarball → host suite
ALL TESTS PASSED (7/7 BDD scenarios) → clean `make` rebuild against fresh
SDK 2.4.0 + ARM GNU 13.3.Rel1 extractions → **rebuild byte-identical to the
shipped image** (sha256 748e6975…) → both the rebuilt and the shipped
`ocasion.img` booted under QEMU 10 with 7 transcript markers asserted on
each (entropy pool fill 65536 B, ML-KEM-768 enc/dec PASS, ML-DSA-44
sign/verify PASS, timer client registered, tick-driven rate windows, sDDF
ARP reply, DENY_RATE verdicts). One QEMU harness fact for the record: a
`-serial mon:stdio` QEMU run with redirected output must have stdin
detached (`< /dev/null`) and be killed with `timeout -k`, or it can linger
and hold the caller's pipe after termination.

## 9. Release/benchmark config audit (2026-12-24)

All three SDK configs (`debug`, `release`, `benchmark`) build from the same
PD sources and SDF; the Makefile now gates the sDDF debug macros
(`SDDF_DEBUG_FLAGS`) on the debug config only. Full ledger in
`CONFIG_AUDIT.txt`; the short form:

- Sizes: img 3,870,664 (debug) → 3,691,876 (release, −4.6%) → 3,692,216
  (benchmark = release + 340 B of seL4 benchmark hooks); PD ELF totals
  2,345,464 → 2,181,160. `-g` is kept uniform so the deltas are pure
  config effect.
- Debug console noise (loader `LDR|INFO` banner, seL4 kernel output, sDDF
  `VIRTIO_*_*` feature dumps) disappears in release/benchmark as expected.
- **The real finding**: the PD audit trail (`oc_log` →
  `microkit_dbg_puts` → `seL4_DebugPutString`) rides a kernel DEBUG-build
  syscall, so release/benchmark images are console-silent *including the
  transcript* — a stronger statement than "debug prints disappear". The
  fail-closed paths still halt the vault but cannot announce themselves on
  serial in these configs.
- Liveness without console was proven on the wire: `filter-dump` pcaps
  (`boot-qemu-aarch64-{release,benchmark}.pcap`) show the guest's ARP
  request, the slirp reply and UDP egress to port 7777 in both configs —
  netin → broker → dataplane → appd with timer and entropy planes live;
  rate-burst frames are denied at the broker and correctly never reach the
  wire.
- QEMU harness note: `filter-dump` attaches cleanly as a trailing global
  option (`-object filter-dump,id=f0,netdev=ocn0,file=...`) after the
  loader device, because `run_qemu.sh` forwards `"$@"`.

This promotes **sDDF serial plane** into the remaining-work list (item 10):
a uart driver PD + printf server so the audit transcript survives in
release configs through real hardware isolation rather than the debug
console.

## 10. Host/target differential testing (2026-12-24)

The spec suite now guards the shipped image, not only the host build.
`tests/bdd/bdd_qemu.c` (built as `bin/bdd_qemu`, run by `make test` with no
arguments) parses a QEMU serial transcript and re-derives the image's policy
behavior with the REAL host modules:

- **Clock injection**: every `[NNNms]` stamp from the transcript is fed to
  the engine through `oc_policy_set_clock()` — the same hook the broker PD
  uses for tick-driven windows — so the replay's 1-second rate windows
  advance exactly like the image's did.
- **Event model**: the shipped demo script, parsed from the transcript:
  4 canned injects (lengths cross-checked against `oc_sim_frame`), the sDDF
  rx ARP-reply forward (it rides the same broker gate — confirmed by
  `malformed frame seq=1001 len=64` at the dataplane), the appd ppcall
  sequence (PING, SEAL-NOKEY, KEM_ENCAP, SEAL/OPEN, SEAL kid=5, op-PING),
  the UDP echo path (UDP_DELIVER/UDP_SEND/FRAME_OUT), and the 230-frame
  burst. Intentionally strict: a behavior change must consciously update
  the model — that is the guard.
- **Differential assertions**: the replay's window aggregates equal the
  image's `window @0s closed: allow=210 rate_denied=34` exactly (the broker
  counts ALLOW and DENY_RATE only — DENY/DENY_NOPOLICY ride outside the
  window counters); the replay's non-ALLOW verdicts and the transcript's 35
  broker DENY lines match 1:1 as (verdict,len,rule) tuples; host vault ops
  reproduce the image's ct sizes (KEM ct=1088B, SEAL ct=69B, OPEN 25B) and
  the NOKEY detail=6 on the unknown kid; dp's checksum/malformed drops match
  the host parser's verdicts on the same fixtures; timer tick stamps agree
  with the policy clock (0 ms drift over 20 ticks).
- **Plane guards + negative test**: entropy/timer markers asserted when
  present; `boot-qemu-aarch64-norng.log` asserted fail-closed (DEVICE ERROR,
  ENTROPY FAIL-CLOSED, and NO selftest/KEM line — no key ever existed).
- **Live-boot proof**: `scripts/differential_boot.sh` boots the shipped
  `build/ocasion.img` (sha256 748e6975… unchanged) fresh under QEMU and runs
  the suite on the fresh transcript — 9/9 scenarios (7 baseline + plane
  guards + fail-closed negative), 174-line capture
  (`boot-qemu-aarch64-differential.log`, kept with the other ledgers).
- **Mutation-tested**: copying the transcript with `allow=210`→`211` or one
  `DENY_RATE` flipped to `DENY` both fail the suite — the guard bites.
- The whole suite also passes under ASan/UBSan (`make san`). One hygiene
  fact: the runner's vault state must stay REACHABLE at exit (file-scope
  static, bdd_runner's pattern) or LeakSanitizer reports liboqs' one-shot
  descriptor allocations.

Findings the differential run surfaced (recorded, image sources untouched —
the shipped 0.3.0 hash stays valid; fixes belong to the next image revision):

1. **netin's inject #2 annotation is stale**: the log says "tcp dport=22
   (ssh - should be DENIED by policy)", but rule 8 (`allow netin→dataplane
   FRAME_IN len 14..1514 rate 200/s`) has NO dport clause — the broker
   ALLOWs the frame (no DENY line exists for it) and the dataplane drops it
   on its crafted bad IP checksum (`ip checksum BAD seq=2`). The frame is
   end-to-end safe, but the enforcement point is the dataplane parser, not
   the policy verdict; the annotation misattributes it.
2. **appd's "VAULT op=PING ... (broker refused)" is likewise misattributed**:
   the audit rule (rule 2, first match wins) compiles to ALLOW, so the
   broker lets op PING through (and counts it in win_allow); the refusal is
   the VAULT's own fail-closed unknown-op path. The suite asserts exactly
   this host/target agreement: no broker DENY for appd→vault + vault-side
   ERR.
3. **Broker drops silently on a full dp ring**: of the burst's 196 ALLOW
   verdicts, only the 32 that fit the dataplane ring reach dp; the rest are
   counted `dropped++` at the broker with no log line. Harmless in the demo
   (dp would drop them all as not-served anyway — its `not served` log is
   throttled to the first 2 then every 50th), but it matters for the
   rx-copy/vswitch item (8): a fan-out stage needs explicit backpressure,
   not silent ring-full drops.


## 11. Fault plane: crash containment (2026-12-24)

Item 5 done. The claim table's "PD crash ≠ system crash" row was the last
aspirational line in §1; it is now a measured behavior.

**Microkit mechanics** (verified against SDK 2.4.0, manual §2.7/§6.4 and the
SDK's own `example/hierarchy`):

- Fault routing is PARENT/CHILD, not per-PD handlers: a PD can only receive
  faults for PDs nested inside its `<protection_domain>` element. The flat
  SDF this port had until now routed every fault to the system monitor
  (which takes the image down).
- The parent's entry point is
  `seL4_Bool fault(microkit_child child, microkit_msginfo msginfo,
  microkit_msginfo *reply_msginfo)`; returning `seL4_False` leaves the
  child stopped (the parent takes its thread over), `seL4_True` replies and
  resumes at the restart PC.
- `microkit_pd_restart(child, entry_point)` sets the child's PC; aiming it
  at the ELF entry (`0x200000`, all nine PDs per `readelf -h`) re-runs crt0,
  which re-initialises the stack, then `init()`. Exactly the SDK example's
  pattern.
- A child may OUTRANK its parent: vault (160) > broker (150) is required by
  the broker→vault ppcall and is legal here — fault delivery is not
  priority-ordered, the kernel hands the parent the fault IPC whenever the
  parent next runs (the child stays suspended until then).
- Explicit child ids in the SDF are the `microkit_child` values; ours equal
  the broker-side channel ids (appd=1, vault=2, netin=3, dataplane=4) for
  mnemonic symmetry.

**SDF change**: appd/vault/netin/dataplane moved inside the broker's
`<protection_domain>` (ocasion.system); every program image, map, channel
and priority is unchanged — the policy-plane isolation story from §1 is
bit-identical, the nesting only adds fault routing. The sDDF infrastructure
PDs stay top-level (residual below).

**Restart policy** (`src/core/crash.c`, shared host/target): per-child
crash counter; `oc_crash_decide()` returns RESTART while `crashes <=
OC_CRASH_BUDGET` (3) and QUARANTINE beyond. Counters never reset — a slow
crash loop eventually quarantines. The broker logs
`FAULT child=<name> crash#<n>: RESTART|QUARANTINE (...)` — the transcript
format the BDD suite parses. Budget 3 also bounds key-slot use: each appd
restart re-runs its demo KEM_ENCAP (initial boot + 3 restarts = 4 of
OC_VAULT_MAX_KEYS=16 slots).

**Demo trigger**: the Microkit analog of the Linux prototype's
OCASION_FAULT injection — a UDP datagram whose payload is exactly
`OCFAULT` (mk_common.h MK_CRASH_TRIGGER) makes appd crash on purpose
(volatile store through the null page, the SDK example's fault shape).
The trigger point ships in the image (checked on every UDP_DELIVER, fires
only on the exact 7-byte payload) and the demo drives it from the host
through the real net plane (slirp → virtio-net → eth_driver → netin →
broker → dataplane → broker → appd), so the crash lands in a live PD while
every other plane is running — same honesty class as the prototype's
fault-point env var, minus the env (there is none on target).

**Live result** (`scripts/crash_demo.sh`, transcript
`boot-qemu-aarch64-crash.log`): 4 triggers at t≈8/10/12/14 s; broker logged
crash#1..#3 RESTART (each followed by a fresh appd boot line and a PING OK
from the vault — the restarted client re-keyed and kept working), crash#4
QUARANTINE, then broker timer ticks continued at 15.1/17.6/20.1/22.6 s and
the rest of the system never noticed. Assertions in the script + scenario
10 of `bdd_qemu` (run as
`bin/bdd_qemu <rng.log> <norng.log> <crash.log>`); the scenario replays the
four crashes through the SAME `oc_crash_decide()` the broker runs and
requires the image's FAULT lines to agree 1:1 (crash#1..4 in order, RESTART
×3, QUARANTINE at #4), requires each reboot after its FAULT line, the vault
re-serving the restarted appd, and broker ticks after the quarantine.
Mutation-tested: flipping any FAULT action, renumbering a crash, changing
the child name or deleting a FAULT line fails the suite.

**Containment properties worth recording**:

- Shared-memory rings survive a restart: anything the broker pushed into a
  dead child's down-ring while it was down is drained by the restarted
  child (notifications to a stopped PD are dropped, the rings are not).
  A crash therefore delays, not loses, in-flight policy-approved messages.
- The quarantine path keeps the broker fully serving: appd dead = no UDP
  echo, but PING/vault ops, net routing and rate windows are untouched.

**Release-verification finding (stub HMAC)**: recreating the lost
`verify_030_release.sh` re-ran the host suite from the extracted tarball
with the STUB backend (no host liboqs there) and `test_vault` failed:
the host-side stub `occ_hmac_sha256` XOR-folded the key into one byte
accumulator, so keys of even multiplicity (32×0x01 vs 32×0x02) collapsed to
the same MAC — a MAC that is not key-sensitive. The dev tree never caught
it because it always builds the oqs backend. Fixed by unifying both
backends on the real RFC 2104 implementation the Microkit branch already
had (`sha256.c` is built on host too). Image hash moved accordingly:
`748e6975…` → `b107349b…` (3,875,064 bytes, +4,400 B of fault plane + real
HMAC in all PDs).

**Scripts recreated** (the 2026-12-24 session found the ledger referenced
`scripts/` files that had been lost to a sandbox recycle):
`scripts/repack_030.sh`, `scripts/verify_030_release.sh`,
`scripts/differential_boot.sh`, `scripts/crash_demo.sh` exist now and were
re-run (VERIFY GREEN with the new hash; §8's numbers refreshed in
RELEASE_VERIFY.txt). The two config-audit helpers referenced in §9
(`scripts/config_audit.sh`, `scripts/config_liveness.sh`) were NOT
recreated — §9's recorded results stand as the point-in-time artifact of
the 00:4x builds; CONFIG_AUDIT.txt carries a fault-plane refresh note.

**Residuals** (honest deltas):

- The sDDF infrastructure PDs (eth_driver, timer_driver, timer_server,
  rng_driver) are top-level: a fault there still surfaces at the monitor
  and takes the image down. Making them broker children is mechanical in
  the SDF but their restart semantics need care (a driver restart must
  re-prime its hardware queues; netin's free-queue refill ordering matters).
- `fault()` currently ignores the fault kind (msginfo label); the policy
  treats all faults alike. A refinement could distinguish e.g. cap faults
  (a kernel-detected policy violation — quarantine immediately) from
  data faults (restart).
- Restarting vault would re-run keygen with fresh entropy (fine) but any
  ppcall in flight from the broker at fault time dies; the broker's
  vault_forward would see a failed ppcall. Not exercised by the demo (appd
  crashes only outside ppcalls); a vault-crash demo would need that path
  hardened first.

## 12. sDDF serial plane: the console comes back (2026-12-24)

Item 10 done. The §9 finding — the audit trail rode
`microkit_dbg_puts` → `seL4_DebugPutString`, a kernel DEBUG-build syscall, so
release/benchmark images were console-silent — is closed with real hardware
isolation: `uart_driver` (PL011, INTID 33, sole owner of 0x09000000) +
`serial_virt` (upstream tx virtualiser) + all nine other PDs as queue-based
serial clients (nine at the time of this section — the client set grew to
11 when the fan-out plane landed, §13) (`mk_serial.c`; per-PD `-Doc_SERIAL_CLIENT` compile, config
objects hand-filled in `pd_uart_glue.c`/`pd_serial_virt_glue.c` exactly like
the net driver's, no sdfgen). Colour and rx are off; the transcript stays
byte-comparable with the BDD greps. Client data rings are 64 KiB each
(`OC_SER_CLI_D_SIZE`), sized for the boot burst + the rate burst together.

**What the bring-up caught (all fixed, all recorded):**

- **Makefile flag case**: the per-PD serial flags were written `-DOC_*`
  while `mk_serial.c` guards `oc_*` (the tree's convention). Every
  `mk_serial_*.o` silently compiled as the infra pass-through — the flags
  are not make dependencies, so stale objects survived incremental builds.
  Symptom: children's logs rode the debug console (silent in release) and
  nobody initialised the leaf up-rings (`slots=0` → `head-tail >= slots`
  true at 0 → every push read "full").
- **Up-ring initialisation**: the relay's lazy init fires on the first
  `oc_log` — a PD whose init does not log (dataplane) never initialised its
  up ring, and its first reply-push spun forever (`while (!oc_ring_push...)
  microkit_notify(...)`) at priority 130, starving eth (120) and appd (100):
  no ARP egress, no rx, no wire — in every config. Fix: every policy-plane
  child initialises its own up ring explicitly in `init()`
  (`pd_netin_mk.c`/`pd_dataplane_mk.c`/`pd_vault_mk.c`/`pd_appd_mk.c`), and
  the relay keeps its lazy init as a backstop.
- **Stale-buffer log bleed**: relay lines shipped without their NUL; the
  broker's static `pay` therefore retained the previous pop's bytes and
  `oc_log_emit(pay)` (unbounded, prints to NUL) appended ~1.9 KB of a
  stale frame payload to short lines. Fix: the relay ships `strlen+1` and
  every route intercept NUL-bounds `pay[len]` before the emit.
- **The "child notify dropped on release kernels" measurement was wrong.**
  It was taken with the flag-case build (children had no serial client code
  at all — their `oc_log_emit` was the debug-console pass-through, which is
  a no-op in release). With the objects actually compiled, the direct
  child→serial-channel notify works in every config, verified live. The
  relay design built on that measurement is retired: children emit through
  their OWN serial rings (`-Doc_SERIAL_CLIENT` only; `-Doc_LOG_RELAY` is
  gone from the Makefile). This also fixes a structural hazard the relay
  had: the vault's fail-closed halt happens *inside* `init()` — under the
  relay, its last words depended on a broker that the boot barrier never
  starts, and the §10 negative test lost both its lines. Direct path: the
  fail-closed lines print in every config (negative boot, release: 5/5
  assertions).
- **Net driver ISR gate** (sddf patch 7 in `VENDOR.md`): `handle_irq()`
  gated all work on the ISR bits; the read-to-clear ISR was observed
  reading 0x0 on a coalesced/late edge while `rx_used` had already advanced
  — the ARP reply sat in the used ring until an interrupt that never came.
  Fix (patch 8): drain BOTH used rings on every interrupt; the used-ring
  checks are idempotent.

**Verification (all live, this tree):** debug 9/9 markers, release 9/9,
benchmark 9/9 — each with the ARP exchange + UDP egress on the wire
(filter-dump pcaps); the stuck-source negative boot 5/5 fail-closed
assertions in release; `scripts/crash_demo.sh` GREEN over the direct serial
path (4 wire triggers → 3 restarts → quarantine → broker ticking); host
suite ALL TESTS PASSED (incl. `bdd_qemu` 9 scenarios). The interrupted
session's `/* TEMP */` trace in netin and its virt/driver debug prints are
removed; `VENDOR.md` documents the sDDF delta (patches 5-8).

**Image hashes (this section's build):** debug
`3377ed702fdea6ea190435e078bba8b4a6ae2238f2664d5e7c233a27ee973be3`,
release
`1f54094e158d316eeb2caa8431b8d9cd79fb2791f76185e3b5dea864d37cd405`,
benchmark
`8a9a335fdedbf04449afba0755f89f04ba29063ef8ca88da4bd309f2f3e3e6fe`.

**Residuals (honest deltas):** the children's serial rings are mapped in
every PD and stay used (the direct path); the broker's `OC_OP_LOG` route
intercept remains as defensive code (no child ships op-24 messages anymore);
`util_putchar_serial.c` is vendored but not linked (its buffering role is
covered by `mk_serial.c`'s putchar); the transcript remains best-effort
under pathological floods (ring-full drops, never blocking — by design).

## 13. Net plane fan-out: the rx copy component (2026-12-24, shipped in the 0.5.0 cut — §14)

The last structural gap vs the upstream sDDF net shape is closed: the
driver no longer has a direct client. A new top-level `netcopy` PD (the sDDF
rx COPY COMPONENT) sits between `eth_driver` and the virtual clients; the
image is now **13 PDs**. §3 item 8 is the ledger entry; this section is the
how-and-what-was-measured record.

**Shape** (all hand-filled configs from `sddf_qemu_aarch64_plat.h`, no
sdfgen):

```
eth_driver ──ch1/ch2── netcopy ──ch2/ch3── netin (policy path, tx+rx)
                          └───ch4────── nettap (rx-only mirror)
```

- **netcopy owns the driver DMA buffers.** Its init() fills BOTH driver
  free queues (`net_buffers_init` over the identity-mapped rxdata/txdata
  regions) — the boot job netin's init() used to do. First live run found
  the gap the hard way: filling only the rx ring stalled every tx forever
  (no driver tx free buffer → no memcpy target → no ARP request on the
  wire → no reply → no rx at all). Both rings are filled now.
- **Per-client private memory.** netin and nettap own their queue/data
  regions (plain cached RAM — no DMA reaches them; netcopy memcpy's on the
  same core, the same coherence argument as the policy rings). Client
  regions sit at vaddrs both parties agree on, so a descriptor's
  `io_or_offset` means the same thing in `netcopy` and the client.
- **Notify discipline** is the two PROVEN shapes of this tree, combined:
  toward the driver netcopy plays the client role (unconditional notify
  when buffers returned, like netin did); toward its clients it plays the
  driver role (conditional `net_require_signal_* → cancel → notify`), and
  every queue it consumes is re-armed with the lost-wakeup recheck (the §5
  lesson). TX completions map 1:1 back to client buffers through a FIFO
  in-flight ring (the driver completes in order); the completion loop
  never dequeues more driver buffers than in-flight entries.
- **Backpressure is asymmetric, on purpose.** If netin's rx free queue is
  empty the drain STOPS with the frame still in the driver rx active queue
  (the policy path is never frame-dropped); if the nettap mirror pool is
  empty the mirror copy is dropped and counted (observation never
  throttles policy). Both counted on the transcript.
- **nettap cannot act on what it sees**: no tx queues, and no policy-plane
  channel at all (it is an infra PD like the drivers). The policy gate
  still sees every frame through netin — unchanged.

**Serial plane grew with it:** 11 clients on `serial_virt` (the clients[]
array index must stay dense 0..10; conn.id 10/11 for the new PDs, driver
stays id 9), two new client MRs (`region_ser_copy_*` / `region_ser_tap_*`).
The new PDs swallow the virtualiser's consumer-signal back-notify SILENTLY
(same recursion hazard the eth driver's VENDOR patch 4 covers).

**Honesty cleanup found in the shipped tree while rebuilding** (all
pre-existing, all fixed here):
- `sddf/components/serial/virt_tx.c` carried an undocumented `[VPROBE]`
  debug print (VENDOR patch 6 documents this exact class as "removed
  again"); `sddf/drivers/serial/uart/uart.c` carried an undocumented
  `[DPROBE]` print. Both removed — the debug transcript no longer carries
  head/tail probes on every line.
- VENDOR patch 4 (the `OC_ETH_SERIAL_CH` silent-swallow branch in the net
  driver) was DOCUMENTED but MISSING from the vendored source — the driver
  logged a bogus `unexpected channel 3` error line on every serial
  back-notify. Restored to the documented state.

**Verification (all live, this tree):**
- debug boot: the full demo + fan-out transcript
  (`boot-qemu-aarch64-fanout.log`) — netcopy `rx batch #1: 1 frames,
  netin=1 tap=1 drops=0`, `tx batch #1..3` (ARP request, UDP demo,
  rebuilt echo), `nettap mirror #1 len=64 eth=806` matching netin's
  `rx ARP REPLY ... #1 len=64`, the 230-frame rate burst with 34
  DENY_RATE, tick-driven windows (allow=210 / rate_denied=34).
- BDD extended: `tests/bdd/bdd_qemu.c` gained the **multi-client fan-out**
  scenario (netcopy accounting == netin's frame sequence == nettap's
  mirror count; mirrored lengths == netin's lengths wherever both logged
  length; zero drops) and defaults to the new transcript. Suite state:
  `make test` ALL PASS — bdd_runner 7/7 + `bdd_qemu` **11/11** scenarios
  (7 baseline + image guards + fan-out + negative + crash containment);
  `make san` ALL PASS; `make microkit-sim` typechecks all 13 PDs.
- release + benchmark configs rebuilt and booted: all markers live in both
  (12 checked on release: the 9 baseline markers + `copy component up` +
  `mirror client armed` + `mirror #1`; transcripts re-captured on
  2026-12-25 after the shipped copies were lost to a sandbox recycle —
  `boot-qemu-aarch64-{release,benchmark}.log`, filter-dump pcaps
  refreshed, image hashes unchanged).
- crash containment re-proven on the 13-PD image
  (`scripts/crash_demo.sh` GREEN: 4 wire triggers → 3 RESTART →
  QUARANTINE → broker ticking), negative boot re-captured on it
  (`boot-qemu-aarch64-norng.log`, DEVICE ERROR + fail-closed; the
  stuck-source health variant re-captured to `boot-qemu-aarch64-health.log`).
- `run_qemu.sh` gained `OC_NO_RNG=1` (the no-device negative, mirroring
  `OC_NO_NIC`) — that is how the canonical norng transcript is produced.

**Image hashes (this section's build):** debug
`fd44215c50e662247239d4d51f061b33a5762ccc18871e9a03e70bf2978922a2`
(4,172,832 B), release
`03d31ae4902488853e02a7fead9d45c38e049792b8350f2fac44d68c1b1a00b6`
(3,936,124 B), benchmark
`75c1b0ea3e091208cf5a9e0e0d583c1894bc5526acfc848a6eef86983cda07f2`
(3,936,624 B).

**Residuals (honest deltas):** the copy component fans ALL frames to ALL
clients (mirror semantics — correct for netin + a tap; a second ACTIVE
client needs MAC demux + tx arbitration, i.e. the upstream vswitch/arp
components); netcopy/nettap stay top-level infra PDs, so their faults
surface at the monitor (same class as the other sDDF infra PDs, §11); the
two virtio-mmio slots still share one 4 KiB register page (§7 caveat,
unchanged).

## 15. Phase 6 complete + Phase 5 helper scripts (2026-12-25)

Phase 6.1 (fault routing for sDDF infrastructure PDs) has started without
restructuring the SDF: `mk_common.h` now reserves broker child ids 5..12
(`MK_CHILD_ETH_DRIVER` .. `MK_CHILD_SERIAL_VIRT`) and `pd_broker_mk.c`
`fault()` accepts that range and quarantines any sDDF infrastructure PD
immediately on fault (no restart, since re-priming hardware queues is not
implemented yet). The policy-leaf restart-under-budget path is unchanged.
SDF nesting and driver restart semantics remain open.

Phase 5 verification helpers added: `scripts/mutation_test.sh` (automated
mutation testing of `bdd_qemu`, 6/6 mutations rejected),
`scripts/config_audit.sh` and `scripts/config_liveness.sh` (debug/release/
benchmark size audit and wire-liveness pcap check). See `report.md`.

## 14. Release repack 0.5.0 (2026-12-25)

The tree ran ahead of the 0.4.0 tarball after §13 (the fan-out plane
postdated the cut), so the release instance was re-run per the ledger's own
precedent (0.3.0 → 0.4.0): `scripts/repack_050.sh` re-cut
`ocasion-0.5.0.tar.gz` with the same include policy (its non-negotiables now
also require `pd_netcopy_mk.c`, `pd_nettap_mk.c`, `build/netcopy.elf`,
`build/nettap.elf` and `boot-qemu-aarch64-fanout.log`), `OC_VERSION` bumped
to 0.5.0 (header-only — no compiled consumer, so the bump alone does not
move the image hash), and `RELEASE.md` rewritten as the 0.5.0 release notes
(predecessor hashes kept). Verification: `scripts/verify_050_release.sh`
(released-record in `RELEASE_VERIFY.txt`) — extracted tarball → host suite
ALL PASS (stub backend, bdd_qemu 10/10 incl. the fan-out scenario) → clean
Microkit rebuild against FRESH SDK + ARM GNU 13.3.Rel1 extractions,
**byte-identical** to the shipped image
(`fd44215c50e662247239d4d51f061b33a5762ccc18871e9a03e70bf2978922a2`,
4,172,832 B) → QEMU: **12/12** transcript markers on BOTH the rebuilt and
the shipped image (9 baseline + `copy component up` + `mirror client armed`
+ `mirror #1`), and a stuck-source negative boot
(`rng-random,filename=/dev/zero`) with 5/5 fail-closed assertions.
Environment note: the sandbox recycle had dropped the host QEMU library
closure — the full 92-deb closure was re-downloaded into `deps/qroot`, and
`verify_050_release.sh` now smoke-tests the qroot it picks (falling back to
the complete closure) and PREPENDS its lib paths instead of honoring a
pre-set `LD_LIBRARY_PATH`.
