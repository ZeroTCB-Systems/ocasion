# Ocasion progress report

Date: 2026-12-25. Version: v0.6.18-rc3. Work directory: `ocasion/`.

## Summary

Ocasion is a gateway OS prototype with two kernels: a Linux host prototype and a seL4 Microkit port. Both share `src/core`, `src/crypto`, and `src/pd`.

Current state: Phases 0 to 6 are complete. Residuals are documented in the honesty ledger (`port/microkit/PORT_NOTES.md`). Release v0.6.18-rc3 is shipped and self-verifying. License: Apache 2.0 (`LICENSE`, `NOTICE`).

## Phase review (per `path.md`)

| Phase | Goal | Status | Release |
|---|---|---|---|
| 0 | Host prototype on Linux | Complete | 0.3.0 |
| 1 | Microkit port skeleton | Complete | 0.3.0 |
| 2 | Hardware planes (sDDF-shaped) | Complete | 0.4.0 |
| 3 | Crypto on target | Complete | 0.4.0 |
| 4 | Fault plane | Complete | 0.5.0 |
| 5 | Verification and release | Complete | 0.5.0 |
| 6 | Open items (honesty ledger) | Complete (residuals documented) | 0.5.0+ |

### Phase 0 - Host prototype
Core modules, crypto (stub + liboqs), PD loops, transport, tests, BDD, fuzz, ASan/UBSan, demo.

### Phase 1 - Microkit port skeleton
Freestanding runtime, 5 PDs, IPC on Microkit, host typecheck.

### Phase 2 - Hardware planes
Net (virtio-net copy component + mirror), timer (CNTP), entropy (virtio-rng DRBG), serial (PL011).

### Phase 3 - Crypto on target
Cross-compiled liboqs, vault backend swap, ML-KEM-768 + ML-DSA-44 selftest, entropy from virtio-rng.

### Phase 4 - Fault plane
Broker children, fault() handler, crash policy, crash demo, BDD scenario 10, fault-kind distinction.

### Phase 5 - Verification and release
bdd_qemu differential, clock injection, window/DENY 1:1, mutation tests, config builds, serial transcript in every config, wire liveness pcaps, release repacks, byte-identical rebuild, negative boot.

### Phase 6 - Open items
6.1 broker fault routing for sDDF infra PDs (quarantine), 6.2 CTR_DRBG (AES-256) module + tests, 6.3 trust root documented (TRUST_ROOT.md), 6.4 second client documented (NET_CLIENT.md).

## Verification state

- `make test`: ALL TESTS PASSED (real liboqs crypto).
- `make san`: ALL TESTS PASSED.
- `make fuzz`: 0 violations (2000 iters each).
- `make demo`: all stages passed.
- `make microkit-sim`: all 13 PDs + mk_entropy typecheck OK.
- Microkit real build: ARM GNU 13.3.Rel1 built the image; booted under QEMU with 12/12 markers.
- `scripts/mutation_test.sh`: 6/6 rejected.
- `scripts/config_liveness.sh`: debug image = 4 packets on the wire.
- CTR_DRBG test: PASS.

## Comparison: current app (v0.6.18-rc3) vs early reference (MikroMetalOS)

| Area | MikroMetalOS (claimed) | Ocasion (current) |
|---|---|---|
| PD isolation | seL4 kernel-enforced | seL4 Microkit image (13 PDs) + Linux host prototype |
| Policy gate | wasm3 | OVM bytecode VM (loop-free) |
| Crypto | ML-KEM-768 + Ed25519 | ML-KEM-768 + ML-DSA-44 (liboqs) |
| Hardware planes | net, timer, entropy, serial | net (copy component), timer, entropy (DRBG), serial (PL011) |
| Fault handling | 11 injections, 0 leaks | crash budget 3, quarantine, live demo |
| Tests | 2.0M Lean 4 cases | unit + BDD + ASan/UBSan + fuzz + differential |
| Source | closed | open, buildable, auditable |

## Bare metal and hardware devices

You can use only the seL4 path (`port/microkit/`). It does not need the Linux host prototype. Get the Microkit SDK 2.4.0 and an aarch64 freestanding cross compiler, then run `make MICROKIT_SDK=<sdk> CROSS=<aarch64-none-elf->`. Flash `ocasion.img` on a supported board. Porting to real hardware needs board-specific SDF and driver MMIO changes, plus Phase 6.3 work (IOMMU, TPM).

## Possible next upgrades

1. Integrate the CTR_DRBG module into mk_entropy behind a compile-time flag.
2. Implement SDF nesting and driver queue re-priming for Phase 6.1.
3. Implement MAC demux and tx arbitration for a second active client (6.4).
4. Implement IOMMU-guarded DMA and TPM-measured boot (6.3).

## License

Apache 2.0. See `LICENSE` and `NOTICE`.