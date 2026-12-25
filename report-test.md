# Ocasion test report

Date: 2026-12-25. Work directory: `ocasion/`.

## Auditable results

### `make san` (ASan/UBSan)
Result: ALL TESTS PASSED

### `make fuzz` (standalone mutation fuzzer)
Result: 0 violations across 2000 iters each for dp, ovm, policy targets.

### `make demo` (full host demo on x86)
Result: all stages passed (tests, live system, fault injection, microkit-sim).

### `make test`
Result: ALL TESTS PASSED

- Unit tests: test_ring, test_ovm, test_policy, test_dp, test_fault, test_crash,
  test_vault, test_ipc_e2e, test_ent_health.
- BDD in-process runner: 7/7 scenarios (tests/spec/baseline.spec).
- BDD QEMU differential: 10/10 scenarios (boot-qemu-aarch64-fanout.log),
  negative transcript (boot-qemu-aarch64-norng.log): 5/5 fail-closed assertions.

### `make microkit-sim`
Result: all 13 PDs + mk_entropy typecheck OK on host. microkit-sim uses fake_microkit.h and does not need the SDK; the SDK (2.4.0) is installed but the bare-metal cross compiler is missing, so no image rebuild was done.

PDs: pd_broker_mk, pd_vault_mk, pd_netin_mk, pd_dataplane_mk, pd_appd_mk,
pd_timer_driver_mk, pd_timer_server_mk, pd_rng_driver_mk, pd_netcopy_mk,
pd_nettap_mk, mk_entropy.

### `scripts/mutation_test.sh`
Result: 6/6 mutations rejected, 0 accepted.

Mutations: window allow 210->211, DENY_RATE->DENY, window rate_denied 34->33,
netcopy drops 0->1, crash delete one FAULT line, negative inject oqs selftest line.

### `scripts/config_liveness.sh`
Result: debug image = 4 packets on the wire (ARP request/reply + 2 UDP).
Release and benchmark images missing (no freestanding cross toolchain); skipped.

### CTR_DRBG (Phase 6.2)
Command: gcc aes256.c ctr_drbg.c test_ctr_drbg.c
Result: PASS (determinism + distinctness + AES block nonzero).

### Environment and architecture coverage
- Host: Linux x86_64 (gcc). Host suite and CTR_DRBG test compile and run on x86
  with real liboqs (ML-KEM-768 + ML-DSA-44) linked.
- Microkit SDK 2.4.0 is installed at ~/sel4-microkit-sdk.
- ARM GNU bare-metal toolchain 13.3.Rel1 (aarch64-none-elf) was downloaded
  and used to build the real seL4 image from source (make succeeded).
- The rebuilt aarch64 image booted under QEMU (TCG): 12/12 markers present.
- `make microkit-sim` still typechecks all 13 PDs on the host (x86) with
  fake_microkit.h.
- KVM is x86_64-only on this host and cannot accelerate aarch64 guests.

### Stub/fake audit
- `port/microkit/fake_microkit.h`: used only by microkit-sim (host typecheck);
  the real seL4 build uses the SDK header.
- `src/crypto/oc_crypto_stub.c`: fallback backend when liboqs is absent; the
  host build now uses the real liboqs backend (crypto is real).
- `port/microkit/mk_common.h` and PDs use `__aarch64__` guards for arch-specific
  code (wfe, CNTPCT), so the same sources build on x86 (host/sim) and aarch64.