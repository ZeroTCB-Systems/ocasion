# Ocasion

**A hard-focused gateway OS prototype** - a buildable, auditable competitor to
MikroMetalOS v0.8.0-rc2, with the same protection-domain architecture and
honest, weaker guarantees: Linux processes instead of seL4 kernel isolation,
plus a working seL4 Microkit port (13-PD image, boots in QEMU, verified
plane by plane).

**Release v0.6.18-rc3**: the Microkit image is assembled with the official
Microkit 2.4.0 SDK and boots in QEMU with **13 protection domains** and four
hardware planes. The net plane has the upstream sDDF **copy component**
shape: a vendored virtio-net driver PD whose single client is `netcopy`,
which owns the DMA buffers and memcpy-fans every ingress frame out to
`netin` (the policy path) and `nettap` (an rx-only mirror that cannot act
on frames). The timer plane advances the policy rate windows on ticks; the
entropy plane keys the vault from virtio-rng through a DRBG with FIPS-style
health tests (startup KAT + noise tests + continuous keystream check,
fail-closed); the PL011 serial plane carries the audit transcript in every
SDK config, release included. The vault runs cross-compiled liboqs
ML-KEM-768 + ML-DSA-44. See `port/microkit/PORT_NOTES.md` for the honesty
ledger and `RELEASE.md` for what this release contains.

> MikroMetalOS publishes claims (10 static PDs, wasm3 policy gate, ML-KEM-768
> vault, 2.0M Lean 4 differential cases, 3.2M fuzz executions, 11 fault
> injections with zero leakage) but no source. Ocasion does the same job with
> code you can actually read, run, fuzz and audit.

## Architecture

```
           +---------------------------------------------+
           |                monitor (TCB)                 |
           |  spawns PDs - owns channels - ENFORCES policy |
           |  audit records -> policy PD -> audit-*.log    |
           +---+----------+----------+----------+---------+
               |          |          |          |
        +------+---+ +----+-----+ +--+-----+ +--+------+
        | policy PD| | vault PD | | netin  | |dataplane|
        | audit +  | | ML-KEM-  | | TUN /  | | in-place|
        | query    | | 768 +    | | sim    | | Eth/IP/ |
        | service  | | ML-DSA-44| | frames | | UDP     |
        +----------+ +----------+ +--------+ +----+----+
                                             |        |
                                        +----+---+ +--+----+
                                        | appd PD| | netin |
                                        | echo + | | egress|
                                        | demo   | +-------+
                                        +--------+
```

- **PDs** are Linux processes. They cannot talk to each other directly:
  every message passes through the monitor, which checks it against the
  compiled policy (deny-by-default). PDs cannot spoof their identity (the
  monitor validates `src` against the ingress ring).
- **IPC** is lock-free SPSC rings of 32 x 4KB bounce pages in shared memory.
  Bounded drops under overload, no malloc, no futexes.
- **Policy** is rule language v2 compiled to a loop-free bytecode VM (OVM):
  forward jumps only => guaranteed termination; fixed stack => bounded;
  all-or-nothing compilation => fail-closed boot. Richer rules: wildcards,
  op lists, length ranges, port and field predicates, rate limits, notes,
  audit flags.
- **Vault PD** isolates keys: ML-KEM-768 (FIPS 203) and ML-DSA-44 (FIPS 204)
  via liboqs. Shared secrets never leave the vault process; SEAL/OPEN run
  inside. Only public keys, ciphertexts and signatures cross IPC.
- **Dataplane PD** parses Ethernet/IPv4/UDP in place (zero-copy), serves UDP
  7777, drops everything else; a separate policy layer bounds frame sizes.
- **netin PD** feeds real frames from a TUN device (`IFF_TUN|IFF_NO_PI`,
  requires root), or canned sim frames otherwise.

## Honest guarantee comparison vs MikroMetalOS claims

| Property | MikroMetalOS (claimed) | Ocasion (this code) |
|---|---|---|
| PD isolation | seL4 kernel-enforced | Linux processes (MADV-dumpable off, distinct UIDs possible) |
| Policy gate | wasm3 policy engine | OVM bytecode in monitor TCB (verifiable, loop-free) |
| Crypto | ML-KEM-768 + Ed25519 | ML-KEM-768 + ML-DSA-44 (liboqs), key isolation by construction |
| IPC | 4KB bounce pages | 4KB bounce pages, SPSC rings, bounded drops |
| no-malloc | claimed | enforced in steady state (static pools/rings) |
| Tests | 2.0M Lean 4 cases + 3.2M fuzz | unit + BDD specs + ASan/UBSan + fuzz harnesses (all runnable here) |
| Fault injection | 11 scenarios, 0 leaks | deterministic injection points + tests |
| Verifiable proofs | Lean 4 (unpublished) | none - documented honestly |

## Quick start

```sh
LIBOQS_DIR=/path/to/liboqs-install ./configure.sh   # or without liboqs (stub backend)
make            # builds oc-monitor + 5 PD binaries + libocasion.a
make test       # unit tests + BDD specs + host/target differential suite
make san        # rebuild everything under ASan/UBSan and run tests
make fuzz       # standalone mutation fuzzers over dp/ovm/policy targets
make demo       # full demo: tests, live system, fault injection, microkit-sim
make microkit-sim   # typecheck the seL4 Microkit port without the SDK
make microkit       # real Microkit build (needs MICROKIT_SDK): cross-compiles
                    # the 13 PDs and assembles ocasion.img with the SDK tool
sudo bin/oc-monitor --run t1 --rules tests/fixtures/rules_baseline.policy \
    --pd-dir bin --netin-mode 1   # real frames from TUN 'ocasion0'
```

Demo output shows: policy verdicts per frame (allow/deny/rate), the isolated
vault round-trip (encaps -> decaps -> seal/open -> sign/verify), a 20,000
round-trip policy-checked throughput measurement, fault-injection behavior,
the audit trail, and the Microkit port typecheck.

## Policy rule language v2 (see docs/POLICY.md)

```
allow src netin     dst dataplane op FRAME_IN        len 14..1514 rate 200/s
deny  src *         dst vault     op *               note "keys never exported"
audit src *         dst *         op PING            note "health probes"
```

Verdicts: ALLOW, DENY, DENY_RATE, DENY_NOPOLICY (fail-closed default).
Compilation is all-or-nothing; a broken ruleset refuses to boot.

## Layout

```
include/ocasion.h      public types/constants (single source of truth)
src/core/              ring, ovm, policy, dp parser, fault, log, sim frames
src/crypto/            liboqs + stub backends, sha256, chacha20
src/pd/                PD loops (policy, vault, netin, dataplane, appd) + shell
src/rt/                monitor (TCB), shm transport
src/net/               TUN front-end
port/microkit/         seL4 Microkit port (real-SDK build: 13 PDs, ocasion.system,
                       Makefile, PORT_NOTES, LIBOQS_PORT, SDDF_NET_PORT,
                       ENTROPY_PORT, boot logs + assembled image; vault runs
                       cross-compiled liboqs ML-KEM-768 + ML-DSA-44; net plane
                       is a vendored upstream sDDF virtio-net driver PD; timer
                       and virtio-rng entropy planes are sDDF-shaped driver
                       PDs; all verified live in QEMU)
third_party/
  liboqs-aarch64-none-elf/  cross-compiled liboqs.a + its headers +
                            oqsconfig.h + CMake toolchain file + reproducible
                            build script (the port Makefile links from here by
                            default - the tree is self-contained)
tests/                 unit tests, BDD specs + runners (in-process bdd_runner,
                       transcript-driven bdd_qemu), fixtures, fuzz corpus
fuzz/                  fuzz targets (dp, ovm, policy) + standalone driver
docs/                  DESIGN.md, POLICY.md
demo.sh                end-to-end demonstration
```

## What it does

- Isolates work into protection domains (PDs). PDs cannot talk to each other directly. Every message goes through a policy broker.
- The broker checks each message against compiled rules. Rules are deny-by-default.
- IPC uses lock-free rings of 4 KB bounce pages in shared memory. There is no malloc in steady state.
- A vault PD holds crypto keys. It runs ML-KEM-768 and ML-DSA-44 via liboqs. Shared secrets never leave the vault.
- A dataplane PD parses Ethernet/IPv4/UDP in place and serves UDP port 7777.
- A netin PD feeds frames from a TUN device or canned sim frames.
- An appd PD runs a demo echo path.
- Hardware planes: net (virtio-net with a copy component and a mirror), timer (rate-limit ticks), entropy (virtio-rng with a DRBG and health tests), and serial (PL011 audit transcript).
- A fault plane restarts a crashed PD up to 3 times, then quarantines it. The system keeps running.

## Use cases

- Secure embedded and IoT gateways that need TLS, ML-KEM, and a vault on a small kernel.
- Industrial and automotive gateways (i.MX, TPM).
- Defense and critical infrastructure that need a small trusted computing base.
- Edge network appliances with policy-gated forwarding.
- Medical or safety-regulated devices that need deterministic behavior.
- Auditing and research: the code is open, buildable, fuzzable, and testable, unlike closed claims.

## Bare metal and hardware devices

You can use only the seL4 path. The seL4 path lives in `port/microkit/`. It does not need the Linux host prototype.

How to use it on bare metal or a device:

1. Get the Microkit SDK 2.4.0 and an aarch64 freestanding cross compiler (aarch64-none-elf-gcc). The host prototype is not needed.
2. In `port/microkit/`, run `make MICROKIT_SDK=<sdk> CROSS=<aarch64-none-elf->`. This builds all PDs and assembles `ocasion.img`.
3. Flash or load `ocasion.img` on a board that seL4 Microkit supports. The current target is `qemu_virt_aarch64` (QEMU `virt` machine, Cortex-A53). For real hardware, you must port the board: update `sddf_qemu_aarch64_plat.h`, the SDF, and the driver MMIO addresses to match your board.
4. Boot. The image runs the broker, vault, netin, dataplane, appd, and the sDDF planes (net, timer, entropy, serial).

Limits on real hardware today:
- The net driver targets virtio-mmio. Your board must have a virtio-net device or you must write a new driver PD.
- The timer driver uses the ARM generic timer (PPI 30). Your board must expose it.
- The entropy driver uses virtio-rng. Your board must have it, or you need a different entropy source.
- The serial driver uses PL011. Your board must have a PL011 UART.
- IOMMU-guarded DMA and TPM-measured boot are not implemented yet (Phase 6.3). DMA is unguarded.
- The two virtio-mmio slots share one 4 KiB register page on the current board. Your board may differ.

In short: the seL4 path is self-contained and buildable. It runs on QEMU today. Moving to real hardware needs board porting and the open Phase 6.3 work.

## License

Ocasion code is licensed under the Apache License, Version 2.0. See `LICENSE`
and `NOTICE`.

Third-party components keep their own licenses (liboqs MIT, sDDF BSD-2,
seL4 Microkit BSD-2). See `NOTICE`.
