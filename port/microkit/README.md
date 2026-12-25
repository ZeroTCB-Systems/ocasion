# Ocasion on seL4 Microkit — assembled with the real SDK

This directory contains the **seL4 Microkit port** of Ocasion, built and
assembled with the **official Microkit 2.4.0 SDK** (`bin/microkit` tool,
board `qemu_virt_aarch64`, config `debug`). The resulting image boots under
QEMU and runs the full Ocasion demo: policy-gated ppcalls, a sealed/opened
vault roundtrip, and a frame pipeline that ingests wire-format
Ethernet/IPv4/UDP frames, gates them through the broker policy engine,
delivers UDP to the app PD, echoes it, and rebuilds a real reply frame.

## Evidence (captured in this tree)

- `build/ocasion.img` — the SDK-assembled system image (3.98 MiB loader image;
  2300 root objects, capdl spec 385.59 KiB — 13 PDs incl. the entropy plane
  and the net fan-out plane).
- `build/report.txt` — the SDK tool's system report (TCBs, priorities, CSpace/
  VSpace objects, IPC buffers, mapped regions).
- `boot-qemu-aarch64.log` — serial capture of a real boot: seL4 loader, kernel
  bootstrap, Microkit monitor, all five PDs, and the complete demo transcript
  (sym-backend era).
- `boot-qemu-aarch64-liboqs.log` — same, after the liboqs cross-compile:
  ML-KEM-768/ML-DSA-44 boot selftest PASS + SEAL/OPEN over the ML-KEM-derived
  key (see `LIBOQS_PORT.md`).
- `boot-qemu-aarch64-sddf.log` — same, with the sDDF virtio-net driver PD:
  real NIC frames cross the guest boundary both ways (see
  `SDDF_NET_PORT.md`).
- `boot-qemu-aarch64-timer.log` — same, with the sDDF-shaped timer plane:
  the policy engine's rate-limit windows advance on timer-server ticks
  (driver PD owns the generic timer + PPI 30; no PD reads the hardware
  counter for policy), proven by a 230-frame rate burst in the transcript.
- `boot-qemu-aarch64-rng.log` — same, with the sDDF entropy plane: virtio-rng
  driver PD posts 65536 B into the shared pool, the vault's keygen draws
  through the SHA-256/ChaCha20 DRBG, refill roundtrip vault→driver→vault OK
  (see `ENTROPY_PORT.md`).
- `boot-qemu-aarch64-norng.log` — the fail-closed negative test: same image,
  virtio-rng device detached (`OC_NO_RNG=1`) → rng_driver logs `DEVICE ERROR`,
  the vault logs `ENTROPY FAIL-CLOSED` and halts before any key exists. No
  fallback entropy, by design. `boot-qemu-aarch64-health.log` is the
  stuck-source variant (`OC_RNG_DEV=/dev/zero`): the startup run test halts
  the vault (see `ENTROPY_PORT.md` §10).
- `boot-qemu-aarch64-fanout.log` — same, with the sDDF net fan-out plane:
  netcopy (copy component) + nettap (rx-only mirror) PDs; every ingress
  frame reaches netin AND the mirror (see `SDDF_NET_PORT.md`, `PORT_NOTES.md`
  §13).
- `third_party/liboqs-aarch64-none-elf/` — the cross-compiled `liboqs.a`
  (457,948 B, 38 members, ELF64/AArch64, ML-KEM-768 + ML-DSA-44 only), its
  generated `oqsconfig.h`, the CMake toolchain file, and a parametrized copy
  of the build script.
- `ocasion.system` — the system description the tool consumed.

## Architecture

| PD | priority | role |
|---|---|---|
| `uart_driver` | 200 | sDDF PL011 driver: sole owner of the UART (GIC INTID 33); the audit console |
| `timer_driver` | 200 | sDDF-shaped generic-timer driver: sole owner of CNTP + PPI 30, `SET_DEADLINE`/`GET_TIME` ppcalls |
| `serial_virt` | 199 | sDDF serial tx virtualiser: multiplexes the 11 client rings into the driver's stream |
| `rng_driver` | 170 | sDDF virtio-rng driver: sole owner of bus.1 (GIC INTID 49); fills the 64 KiB entropy pool |
| `vault` | 160 | key-isolated crypto ops (PPC server); real ML-KEM-768 + ML-DSA-44 via cross-compiled liboqs; keys never leave the PD |
| `timer_server` | 155 | sDDF-shaped timer server: validates client periods, free-running deadlines, tick fan-out |
| `broker` | 150 | mediation TCB: policy enforcement point for every cross-PD hop; registers the 100ms tick and drives its rate windows from it; fault() handler for its four CHILDREN |
| `netin` | 145 | frame source/sink: canned sim frames + sDDF net CLIENT of netcopy; pushes every frame through the policy gate |
| `netcopy` | 140 | sDDF **rx copy component**: the driver's single client; owns the DMA buffers; memcpy fan-out to netin + nettap, tx fan-in |
| `nettap` | 135 | passive rx-only mirror client: counts/logs every frame; no tx queues, no policy channels |
| `dataplane` | 130 | in-place Ethernet/IPv4/UDP parse (bounds + checksum), frame rebuild |
| `eth_driver` | 120 | vendored upstream **sDDF virtio-net driver**; owns virtio-mmio regs + edge IRQ 48 |
| `appd` | 100 | application + demo driver (ppcall client) |

Rows read in boot order (Microkit boots by descending priority). Every
ppcall chain ascends: appd(100) -> broker(150) -> vault(160), and
broker(150) -> timer_server(155) -> timer_driver(200).

The policy plane is unchanged (each policy leaf has exactly one channel to
the broker). The sDDF hardware planes: the net plane has the upstream
**copy component** shape — eth_driver <-> netcopy (rx id 1 / tx id 2), then
netcopy <-> netin (rx/tx) and netcopy <-> nettap (rx, mirror); the entropy
plane adds rng_driver <-> vault (notify-only, id 1); the timer plane adds
driver <-> server and server <-> broker (id 5, the broker being the ppcall
client). netcopy/nettap are the only PDs besides netin that touch net-plane
state, and nettap cannot act on frames (no tx, no policy channels);
timer_driver is still the only PD that touches timer hardware and
rng_driver the only PD that touches the rng device.

Structural isolation: **each leaf PD has exactly one channel — to the
broker** (`ocasion.system`). appd cannot address vault, netin or dataplane
even in principle; every cross-PD interaction is either a protected procedure
call (`appd → broker → vault`) or a policy-checked notification + SPSC ring
hop through the broker (netin/dataplane/appd ↔ broker).

Shared regions carry the same 4KB bounce-page SPSC rings as the Linux
prototype (`oc_channel`, 32 × 4KB pages per direction) plus an 8KB payload
stage for vault ops (payloads don't fit in 120 message registers). Region
symbols are bound via `<map ... setvar_vaddr="..."/>`; the microkit tool
patches their stored values at assembly time.

## Building (reproduce)

Prerequisites:
1. Microkit SDK 2.x (tested: 2.4.0, linux-x86-64) from
   <https://github.com/seL4/microkit/releases>
2. An aarch64 cross GCC (ARM GNU `aarch64-none-elf`, or a buildroot-style
   cross gcc; the Makefile takes `CROSS=` as the binary prefix)
3. The cross-compiled liboqs archive: build it with
   `third_party/liboqs-aarch64-none-elf/build_liboqs_cross.sh` (env:
   `OQS_SRC`, `CROSS_BIN`; see `LIBOQS_PORT.md` §9) and pass its install
   dir via `OQS_INSTALL=`. A prebuilt `liboqs.a` ships in that directory.
4. QEMU ≥ 8 (`qemu-system-aarch64`) for the boot test

```sh
# one-time: cross-compile liboqs (ML-KEM-768 + ML-DSA-44, freestanding)
OQS_SRC=/path/to/liboqs-0.12.0 CROSS_BIN=/path/to/aarch64/bin \
    ./third_party/liboqs-aarch64-none-elf/build_liboqs_cross.sh

MICROKIT_SDK=/path/to/microkit-sdk-2.4.0 \
CROSS=aarch64-none-elf- \
OQS_INSTALL=/path/to/install-aarch64-none-elf \
    make -f Makefile

# boot it (command per docs.microkit.org, qemu_virt_aarch64):
./run_qemu.sh build/ocasion.img
```

`./build.sh` is a thin wrapper around the Makefile; the top-level
`make microkit` target calls it with `MICROKIT_SDK` from the environment.

`make -C ../.. microkit-sim` still typechecks all 13 PDs + the entropy
module on the host against `fake_microkit.h` (API-matched to the real 2.4.0
header) without any SDK installed.

## API notes (verified against SDK 2.4.0's `microkit.h`)

- PD entry points: `init()`, `notified(ch)`, and the PPC handler
  `protected(ch, msginfo)` — one dispatcher per PD, channel id as argument.
- `microkit_msginfo_new(label, count)` takes **two** arguments (label +
  MR count); data rides message registers (`microkit_mr_set/get`).
- `pp="true"` goes on the **caller's** `<end>` of a channel; a PPC caller
  must have **strictly lower priority** than the callee (the tool enforces
  this — broker 150 < vault 160, appd 100 < broker 150).
- Notifications precede init: the monitor queues notification words, so a
  signal sent from an earlier-booting PD's `init()` is delivered after the
  receiver's `init()` returns (we rely on this for the boot-time kick).
- Boot order is by priority (higher first); rings are initialized exactly
  once by the first policy-side PD (broker) — later-booting leaf PDs must
  not re-init shared rings or they orphan already-routed messages.
- Stack discipline: `oc_policy_set` is ~136KB (64 rules × 256-ins OVM
  programs) — it must live in bss, never on a PD stack.

## Demo transcript (what the boot log shows — liboqs → sDDF net → timer eras)

```
[vault-mk]  booted: backend=liboqs (keys never leave this PD)
[vault-mk]  oqs selftest: ML-KEM-768 enc/dec PASS, ML-DSA-44 sign/verify PASS
[vault-mk]  oqs heap pool: high-water 752 B of 65536 B (one-shot struct allocs)
[broker]    booted: 14 rules compiled (embedded baseline), regions mapped
[netin-mk]  inject #1 len=55: udp 10.0.0.9:5000 -> 10.0.0.1:7777 'hello ocasion'
[netin-mk]  inject #2 len=54: tcp dport=22 (ssh - should be DENIED by policy)
[netin-mk]  inject #3 len=1942: udp len 1942 > 1514 (should be DENIED by len bound)
[netin-mk]  inject #4 len=52: udp dport=9999 (ALLOW by policy, dropped by dataplane)
[broker]    DENY netin->dataplane op=20 len=1942 verdict=DENY_NOPOLICY
[dp-mk]     ip checksum BAD seq=2 dropped
[dp-mk]     frame seq=4 proto=17 dport=9999 not served - dropped
[appd-mk]   PING: OK (allowed by policy)
[appd-mk]   SEAL: ERR detail=OC_ERR_NOKEY (expected: key slots are vault-private,
            created only by KEM_ENCAP)
[appd-mk]   KEM_ENCAP: OK ct=1088B kid=0 (real ML-KEM-768 encaps (liboqs aarch64-none-elf))
[appd-mk]   SEAL kid=0 (ML-KEM-derived ss): OK ct=69B (chacha20+HMAC-SHA256 in vault PD)
[appd-mk]   OPEN: OK roundtrip verified (ML-KEM-derived key, 25B plaintext matches)
[appd-mk]   SEAL kid=5: ERR detail=6 (expected: key slots are vault-private)
[appd-mk]   VAULT op=PING: DENY (broker refused, fail-closed)
[appd-mk]   UDP 5000->7777 (13B) - echoing via dataplane
[dp-mk]     rebuilt reply frame len=55 (eth+ipv4+udp, csum fresh)
[netin-mk]  egress FRAME_OUT #1 len=55 (sddf tx -> NIC)

--- sDDF virtio-net era (boot-qemu-aarch64-sddf.log) ---
[netin-mk]  sddf tx ARP request: who has 10.0.2.2? tell 10.0.2.15 (real NIC frame)
[ETH DRIVER] irq status=0x1 (rx_used idx=1 tx_used idx=2)
[netin-mk]  sddf rx ARP REPLY: 10.0.2.2 is at 52:55:a:0:2:2 (real NIC frame #1)
[netin-mk]  sddf tx UDP 10.0.2.15:7777 -> 10.0.2.2:7777 len=90 (on the wire)
[netin-mk]  sddf rx UDP 10.0.2.2:38374 -> 7777 (payload 59B): "hello ocasion - real rx frame from the host (#2)
[netin-mk]  egress FRAME_OUT #2 len=101 (sddf tx -> NIC)   <- echoed back through the policy gate

--- sDDF timer era (boot-qemu-aarch64-timer.log) ---
[timer-drv]  booted: generic timer CNTP owner, freq=62500 kHz, irq=30 (ppi, level)
[timer-srv]  client registered: period=100ms (6250000 ticks, free-running)
[broker]     rate windows: tick-driven (timer server, period=100ms)
[timer-srv]  tick #1 delivered to broker (period 100ms)
[broker]     timer tick #1: policy clock=220ms
[broker]     window @0s closed (tick-driven): allow=210 rate_denied=34

(rate burst: 230 frames injected after the NIC demo completed; the
 exhausted 1s window yields 32 DENY_RATE verdicts at rule 8; ticks stay
 drift-free - 25 ticks = exactly 2500ms over the 27s run)
```

## What remains (honest gaps)

See `PORT_NOTES.md` for the full delta analysis. Headlines:
1. ~~**ML-KEM-768 / ML-DSA-44 on target**~~ — **DONE**: real liboqs
   (`third_party/liboqs-aarch64-none-elf/`), verified in QEMU
   (`LIBOQS_PORT.md`). Caveat: keygen/signing entropy is a CNTPCT-seeded PRNG
   (demo-grade); production needs a real entropy source.
2. ~~**sDDF virtio-net driver PD**~~ — **DONE**: upstream sDDF virtio-mmio
   driver vendored as the `eth_driver` PD; netin is its sDDF client; real
   frames verified both ways in QEMU (`SDDF_NET_PORT.md`,
   `boot-qemu-aarch64-sddf.log`).
3. ~~**Timer server PD**~~ — **DONE**: sDDF-shaped timer_driver +
   timer_server PDs; rate-limit windows advance on notification ticks via
   `oc_policy_set_clock()`; the broker no longer reads the hardware counter
   for policy (`PORT_NOTES.md` §6, `boot-qemu-aarch64-timer.log`).
4. ~~**Production entropy for the vault**~~ — **DONE**: sDDF virtio-rng
   driver PD fills a shared pool; the vault's
   `OQS_randombytes_custom_algorithm` is a SHA-256/ChaCha20 DRBG over that
   pool; fail-closed verified with the device detached
   (`ENTROPY_PORT.md`, `boot-qemu-aarch64-rng.log` + `-norng.log`).
   Residual: no FIPS-style DRBG health tests yet (ENTROPY_PORT §4).
5. ~~**Fault policy**~~ — **DONE**: appd/vault/netin/dataplane are broker
   CHILDREN; their faults hit the broker's `fault()` entry point — restart
   under budget (3), quarantine beyond; proven live on the wire
   (`PORT_NOTES.md` §11, `boot-qemu-aarch64-crash.log`,
   `scripts/crash_demo.sh`). Residual: sDDF drivers stay monitor-handled.
6. ~~**Host/target differential testing**~~ — **DONE**: the 7 baseline BDD
   scenarios replay the QEMU transcript through the real host modules,
   plus plane guards and the fail-closed negative (`bdd_qemu`, §10);
   scenario 10 guards the crash transcript.
7. ~~**release config build + benchmark config**~~ — **DONE**: all three
   SDK configs build from the same sources; debug console noise gone in
   release/benchmark; liveness proven on the wire via filter-dump pcaps
   (§9, `CONFIG_AUDIT.txt`). Finding: the audit trail rides the kernel
   DEBUG console, so release/benchmark are console-silent — that created
   item 10 (sDDF serial plane).
8. ~~**Rx copy component / vswitch**~~ — **DONE** (shipped in the 0.5.0
   cut, `PORT_NOTES.md` §13/§14): the `netcopy` copy component is the driver's
   single client and fans every ingress frame out to netin (policy path)
   and `nettap` (rx-only mirror) with per-client private memory; verified
   in all three SDK configs and guarded by BDD scenario 8
   (`boot-qemu-aarch64-fanout.log`). Residual: MAC-based demux + N-client
   tx arbitration (upstream vswitch/arp components) remain open for a
   second ACTIVE client.
9. ~~**sDDF serial plane**~~ — **DONE**: uart_driver + serial_virt + every
   other PD as a serial client; the audit transcript rides the PL011 in
   every SDK config (§12).
10. ~~**DRBG hardening**~~ — **DONE**: FIPS-style health tests (startup +
    continuous) fail-closed into the vault halt (ENTROPY_PORT.md §10,
    `boot-qemu-aarch64-health.log`). Residual: an SP 800-90A *validated*
    CTR_DRBG swap is optional and open.
11. **Hardware trust root**: IOMMU-guarded DMA + TPM-measured boot; also
    resolves the shared virtio register page caveat (§7). Open.
12. **Fault routing for the sDDF infra PDs** (drivers, timer server,
    netcopy, nettap, uart_driver, serial_virt): their faults still surface
    at the monitor (§11 residual). Open.
