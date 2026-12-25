# Ocasion development path

This file maps the phases, tasks, and subtasks that produced the two
kernels (Linux host prototype + seL4 Microkit port) and that guide
further development. Work in the `ocasion/` directory.

## Phase 0 - Host prototype (Linux)

Goal: a runnable, testable gateway OS on Linux processes.

- Task 0.1 - Core modules
  - Subtask: ring (SPSC, 32 x 4 KB bounce pages)
  - Subtask: OVM bytecode VM (loop-free, forward jumps only)
  - Subtask: policy compiler (rule language v2 -> OVM)
  - Subtask: dataplane parser (Ethernet/IPv4/UDP, in place)
  - Subtask: fault injection points
  - Subtask: log + sim frames
- Task 0.2 - Crypto
  - Subtask: stub backend
  - Subtask: liboqs backend (ML-KEM-768, ML-DSA-44)
  - Subtask: sha256, chacha20
- Task 0.3 - PD loops
  - Subtask: policy, vault, netin, dataplane, appd
  - Subtask: pd_shell + monitor TCB
- Task 0.4 - Transport
  - Subtask: POSIX shm rings
  - Subtask: TUN front-end
- Task 0.5 - Tests and demo
  - Subtask: unit tests (ring, ovm, policy, dp, fault, vault, ipc)
  - Subtask: BDD scenarios
  - Subtask: fuzz targets (dp, ovm, policy) + standalone driver
  - Subtask: ASan/UBSan build (`make san`)
  - Subtask: demo script

## Phase 1 - Microkit port skeleton

Goal: compile the same core on seL4 Microkit and boot in QEMU.

- Task 1.1 - Freestanding runtime
  - Subtask: mk_libc (memcpy, vsnprintf, strtoul, ...)
  - Subtask: log_mk, fault_mk
  - Subtask: rules_embed (compiled baseline policy)
- Task 1.2 - PDs (5)
  - Subtask: broker (policy gate, TCB)
  - Subtask: vault
  - Subtask: netin
  - Subtask: dataplane
  - Subtask: appd
- Task 1.3 - IPC on Microkit
  - Subtask: memory regions + maps per ring pair
  - Subtask: ppcall protocol (MR0..5 + 8 KB stage)
  - Subtask: channel capability as identity
- Task 1.4 - Host typecheck
  - Subtask: fake_microkit.h
  - Subtask: `make microkit-sim` for all PDs

## Phase 2 - Hardware planes (sDDF-shaped)

Goal: real device drivers as separate PDs.

- Task 2.1 - Net plane
  - Subtask: vendored virtio-net driver PD (eth_driver)
  - Subtask: netcopy (rx copy component, owns DMA buffers)
  - Subtask: nettap (rx-only mirror, counts/logs)
  - Subtask: per-client private memory
  - Subtask: asymmetric backpressure (netin stalls, mirror drops)
- Task 2.2 - Timer plane
  - Subtask: timer_driver (CNTP owner, PPI 30)
  - Subtask: timer_server (deadlines, tick fan-out)
  - Subtask: broker registers 100 ms tick, oc_policy_set_clock hook
- Task 2.3 - Entropy plane
  - Subtask: rng_driver (virtio-rng, bus.1, INTID 49)
  - Subtask: 64 KiB pool + SPSC byte ring
  - Subtask: SHA-256/ChaCha20 DRBG
  - Subtask: FIPS-style health tests (startup + continuous, fail-closed)
  - Subtask: negative boots (no device, stuck source)
- Task 2.4 - Serial plane
  - Subtask: uart_driver (PL011, INTID 33)
  - Subtask: serial_virt (tx virtualiser)
  - Subtask: all PDs as serial clients

## Phase 3 - Crypto on target

Goal: real post-quantum crypto inside the vault PD.

- Task 3.1 - Cross-compile liboqs
  - Subtask: aarch64-none-elf build script
  - Subtask: vendored liboqs.a + headers in tree
- Task 3.2 - Vault backend swap
  - Subtask: oc_crypto_oqs.c linked into vault only
  - Subtask: 64 KiB bounded heap pool
  - Subtask: ML-KEM-768 + ML-DSA-44 selftest on target
  - Subtask: entropy from virtio-rng DRBG

## Phase 4 - Fault plane

Goal: a crash in one PD does not crash the system.

- Task 4.1 - Fault routing
  - Subtask: appd/vault/netin/dataplane become broker children
  - Subtask: broker fault() handler
  - Subtask: microkit_pd_restart at ELF entry
- Task 4.2 - Restart policy
  - Subtask: crash.c (budget 3, then quarantine)
  - Subtask: crash demo (4 triggers -> 3 restarts -> quarantine)
  - Subtask: BDD scenario 10

## Phase 5 - Verification and release

Goal: prove host and target agree, ship a reproducible image.

- Task 5.1 - Differential testing
  - Subtask: bdd_qemu parses QEMU transcript
  - Subtask: clock injection via oc_policy_set_clock
  - Subtask: window aggregates + DENY lines match 1:1
  - Subtask: mutation tests
- Task 5.2 - Configs
  - Subtask: debug/release/benchmark builds
  - Subtask: serial transcript in every config
  - Subtask: wire liveness via pcaps
- Task 5.3 - Release repacks
  - Subtask: 0.3.0, 0.4.0, 0.5.0 tarballs
  - Subtask: byte-identical rebuild verification
  - Subtask: negative boot (stuck source) in verify script

## Phase 6 - Open items

Goal: close the remaining honesty-ledger gaps.

- Task 6.1 - Fault routing for sDDF infrastructure PDs
  - Subtask: drivers + serial plane + netcopy/nettap as broker children
  - Subtask: restart semantics for drivers (re-prime queues)
- Task 6.2 - Validated DRBG
  - Subtask: swap SHA-256/ChaCha20 for SP 800-90A CTR_DRBG (optional)
- Task 6.3 - Hardware trust root
  - Subtask: IOMMU-guarded DMA
  - Subtask: TPM-measured boot
  - Subtask: resolve shared virtio register page
- Task 6.4 - Active second network client
  - Subtask: MAC-based demux
  - Subtask: N-client tx arbitration (vswitch/arp components)

## Two-kernel workflow

- Use the Linux prototype for: fast iteration, unit tests, BDD, fuzzing,
  ASan/UBSan. Run `make test`, `make san`, `make fuzz`, `make demo`.
- Use the Microkit port for: the auditable image, isolation claims, QEMU
  boot, hardware planes. Run `make microkit-sim` (no SDK) or build with
  the SDK and boot via `run_qemu.sh`.
- Shared code lives in `src/core/`, `src/crypto/`, `src/pd/`. Keep changes
  there compatible with both builds (`-ffreestanding` on Microkit).
- After a change, run `make test` (host) and `make microkit-sim` (port)
  before committing. Rebuild the image and re-run the verify script for
  releases.

## Note:
- after each test/dev, stop each running process from the "leftover test processes"; not touch the system/host machine processes.
- use`[complete][in-process][]` after each run on phase items

## Progress (2026-12-25)

- Phase 5: verification helpers added: `scripts/mutation_test.sh` (automated
  mutation testing of `bdd_qemu`), `scripts/config_audit.sh` and
  `scripts/config_liveness.sh` (debug/release/benchmark audit + wire liveness).
- Phase 6: completed. 6.1 broker fault routing for sDDF infra PDs (quarantine),
  6.2 CTR_DRBG (AES-256) module + tests, 6.3 trust root documented
  (TRUST_ROOT.md), 6.4 second client documented (NET_CLIENT.md). Residuals
  (SDF nesting, integration, IOMMU/TPM hardware) are documented.
- Report: see `report.md` for full progress and next upgrades.
