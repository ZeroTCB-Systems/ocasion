# ENTROPY_PORT.md — production entropy for the vault PD (sDDF virtio-rng plane)

Status: **done and verified on target, fail-closed path verified too, and
the DRBG is health-tested (startup KAT + continuous tests, §4/§10).** The
vault's key-generation randomness is drawn from the virtio-rng device
through a dedicated driver PD and a SHA-256/ChaCha20 extract-then-expand
DRBG. The CNTPCT-seeded xorshift64* demo PRNG (LIBOQS_PORT.md §8 delta 1) is
**removed from the image** — there is no time-based fallback anywhere.

Companion documents: `PORT_NOTES.md` (overall port), `LIBOQS_PORT.md`
(crypto backend), `boot-qemu-aarch64-rng.log` (serial transcript of the
verified boot), `boot-qemu-aarch64-norng.log` (the fail-closed negative
test: same image, virtio-rng device detached), `boot-qemu-aarch64-health.log`
(the hardened boot: health tests inline, everything downstream still green)
and `boot-qemu-aarch64-zerorng.log` (the health-test negative: a stuck
noise source from `rng-random,filename=/dev/zero` is caught at startup).

## 1. Result summary

| Item | Value |
|---|---|
| Entropy source | QEMU `virtio-rng-device` on virtio-mmio **bus.1** (0x0a000200), modern v2 transport, device ID 4, backed by QEMU's `rng-builtin` (host `getrandom`) |
| Device IRQ | GIC INTID **49** (SPI 17, edge) — `<irq irq="49" id="0" trigger="edge"/>` |
| Driver PD | `rng_driver` (priority 170, boots before the vault's 160) — sole owner of the device, its IRQ, and the DMA staging memory |
| Client | `vault` PD, single notify-only channel + a **read-only window** over the shared entropy pool |
| Pool | `region_rng_pool` (128 KiB RAM region): 64-byte header + 65536-byte SPSC byte ring, free-running counters (same convention as the `oc_channel` rings) |
| DRBG | SHA-256 fold + ChaCha20 expand (in-tree RFC 8439 code), per-call nonce derived from key+gen_index, 1 MiB no-entropy continuation cap |
| Boot fill | 16 × 4 KiB WRITE descriptors, kicked once, drained once: **65536 B posted, 0 dropped, 16 descriptors parked, 0 errors** |
| Verified | ML-KEM-768 enc/dec PASS + ML-DSA-44 sign/verify PASS with the new provider; refill roundtrip vault→driver→vault OK; negative test halts the vault before any keygen |

## 2. The chain

```
QEMU rng-builtin (host getrandom)
  -> virtio-rng device (virtio-mmio bus.1, modern v2)
  -> rng_driver PD          pd_rng_driver_mk.c   (device owner, DMA staging)
  -> region_rng_pool        SPSC byte ring        (driver writes, vault reads)
  -> mk_entropy.c           extract-then-expand DRBG (vault-local)
  -> OQS_randombytes        oc_crypto_oqs.c occ_random -> oc_ent_random
  -> ML-KEM-768 / ML-DSA-44 keygen & signing
```

The plane follows the same sDDF shape as the net and timer planes:
driver PD owns the hardware, the client PD never sees a device register,
and the interface is notification-driven (no ppcall — the vault cannot
block on the driver, and the driver cannot spy on vault ops).

## 3. Protocol (mk_entropy.h is the shared contract)

- Pool header: `magic, ready, size, wptr, rptr, seq, dropped, errors` (all
  `volatile uint32_t`) + `data[65536]`. Single-hart image, cached mapping on
  both sides, no DMA ever touches the pool (the driver copies out of its own
  uncached staging buffers first) → volatile + compiler barriers suffice.
- Driver: after every fill batch bumps `seq`, sets `ready`, notifies the
  vault. Drained descriptors are **parked** while the pool lacks room for a
  full 4 KiB buffer and re-offered by the next topup — the device is never
  fed faster than the vault consumes (boot log: `parked 16`, `dropped 0`).
- Vault: `oc_ent_random()` folds 32 fresh pool bytes into the key on every
  call when available, then expands via ChaCha20. `oc_ent_probe_refill()`
  proves the vault→driver→vault notify loop at boot (watches `seq`).

## 4. The DRBG (and what it is not)

Construction, in one line: `key = SHA256(domain8 ‖ old key ‖ fresh32 ‖ gen_index8)`,
then `output = ChaCha20(key, SHA256("OcationN" ‖ key ‖ gen_index)[0..12],
counter=1) XOR zeros`. `gen_index` increments on every key change, so
keystreams never repeat even without fresh entropy.

Honesty ledger for this construction:

- **Not a validated SP 800-90A generator.** It is an extract-then-expand
  design over two real, well-understood primitives (SHA-256, RFC 8439
  ChaCha20) chosen because they already exist in-tree as no-malloc,
  self-contained code. A production claim would swap this for a reviewed
  CTR_DRBG / HMAC_DRBG (or the NIST-approved path of a certified hwrng).
- **Health tests are implemented** (FIPS 140-style; the closing delta of
  this ledger): startup construction known-answer test + startup/continuous
  noise-source tests (run, repetition, adaptive proportion) + a continuous
  DRBG-output repetition test, all fail-closed. Shape and scope in §10.
- **Deterministic continuation is capped**: more than 1 MiB expanded since
  the last successful entropy fold → vault halts (unreachable with
  rng-builtin, meaningful on a slow real hwrng).
- **Reseed interval**: entropy is folded on every generate() call (cheap
  here: pool is 64 KiB, requests are hundreds of bytes), which is
  conservative-by-construction rather than a tuned policy.

## 5. Fail-closed contract (the point of this task)

`OQS_randombytes`'s callback cannot signal failure, so failure means halt:

- boot: `oc_ent_init()` requires a valid pool (magic + ready + ≥64 bytes).
  Failure → `ENTROPY FAIL-CLOSED` log + vault halts **before** becoming a
  ppcall server, so no key material can exist and no broker ppcall can hang
  mid-operation.
- steady state: starved request → bounded spin with periodic re-kick of the
  driver → beyond the spin budget or the 1 MiB continuation cap → halt.
- **No CNTPCT fallback exists anywhere in the entropy path.** The old
  behavior (deterministic keys per boot) now requires a hardware fault.

Verified negative test (`boot-qemu-aarch64-norng.log`, same image, rng
device detached from the QEMU command line):

```
[rng-drv] DEVICE ERROR: DeviceID != 4 (entropy) (vault will fail closed, not fall back)
[vault-mk] entropy: pool magic 0 (expected 4f43524e) - rng_driver did not fill it
[vault-mk] ENTROPY FAIL-CLOSED: entropy pool invalid or starved
[vault-mk] vault halts before serving any op (no fallback entropy, by design)
```

liboqs' own embedded fail-closed system-RNG path (fprintf → serial, exit →
halt) remains intact and still unused — the custom algorithm is installed
before any keygen, exactly as in LIBOQS_PORT.md §6.

## 6. Verified boot transcript (`boot-qemu-aarch64-rng.log`, exact lines)

```
[rng-drv]  booted: virtio-rng @a000200 (bus.1) irq=49 dev=4 vq=16 x 4096 B
[rng-drv]  entropy posted: 65536 B into pool (dropped 0 B, kicks 1, parked 16, errors 0)
[vault-mk] entropy: source=virtio-rng(virtio-mmio bus.1, 16x4KB buffers), drawn=64 B (key changes=1, noent=0)
[vault-mk] booted: backend=liboqs (keys never leave this PD)
[vault-mk] oqs selftest: ML-KEM-768 enc/dec PASS, ML-DSA-44 sign/verify PASS
[vault-mk] oqs heap pool: high-water 752 B of 65536 B (one-shot struct allocs)
[vault-mk] entropy refill roundtrip: OK (key changes=5, drawn=192 B)
```

(This is the pre-hardening boot, kept as the release-0.3.0 record. The
current image boot — health tests inline, `drawn=4096 B` for the startup
health window — is recorded in §10 / `boot-qemu-aarch64-health.log`.)

Everything downstream is unchanged and still passes: ARP reply learned,
UDP egress on the wire, rate window closed with `allow=210 rate_denied=34`,
KEM_ENCAP ct=1088 B, SEAL/OPEN roundtrip verified.

## 7. Guarantee deltas / caveats (honesty ledger)

1. **Entropy authenticity is bounded by board trust.** QEMU's rng-builtin
   draws from the host kernel — inside this demo the "hardware RNG" is the
   QEMU process. On a real board the same driver shape applies unchanged to
   a SoC hwrng register block (the device-specific part is ~20 lines).
2. **Shared virtio register page**: Microkit frames are 4 KiB minimum while
   virtio-mmio slots are 0x200 apart, so bus.0 (eth_driver) and bus.1
   (rng_driver) hold caps to the SAME page; each driver only touches its own
   0x200 block, but a malicious eth_driver could technically poke the rng
   registers. Disappears with an IOMMU story or on SoCs where the hwrng
   lives on its own page. Recorded in PORT_NOTES.md §1.
3. **No IOMMU on the DMA staging memory** — same as the net plane; the
   driver's 64 KiB staging region is ordinary RAM identity-mapped.
4. **No validated DRBG / limited FIPS posture** — the construction is not
   a reviewed SP 800-90A generator, and the health tests (§10) follow the
   SP 800-90B shapes but have not been through a certification process.
5. What still reads CNTPCT on target: `oc_log()` timestamps only
   (diagnostics, not policy, not key material). The policy engine's
   rate-limit windows were already tick-driven (PORT_NOTES §6).

## 8. Files touched

| File | Change |
|---|---|
| `port/microkit/pd_rng_driver_mk.c` | NEW — virtio-rng driver PD (probe, v2 queue setup, snapshot-drain + descriptor parking, IRQ + refill-notify topup) |
| `port/microkit/mk_entropy.h` / `mk_entropy.c` | NEW — pool contract; vault-side pool consumer + DRBG + fail-closed runtime |
| `port/microkit/mk_entropy.h` / `mk_entropy.c` (hardening) | health-test layer: startup KAT (fixed test ctx), run/repetition/APT noise tests (startup + continuous), keystream repetition test, fail hook for host tests — see §10 |
| `port/microkit/pd_vault_mk.c` | entropy init before anything else + fail-closed halt; refill-roundtrip probe; RNG-channel notified() |
| `src/crypto/oc_crypto_oqs.c` | `occ_random` (Microkit branch) forwards to `oc_ent_random`; CNTPCT xorshift64* deleted |
| `port/microkit/ocasion.system` | 3 new memory regions, `rng_driver` PD, vault pool map, notify channel |
| `port/microkit/sddf_qemu_aarch64_plat.h` | entropy-plane constants (bus.1, IRQ 49, hwring/hwdata/pool, channel ids) |
| `port/microkit/mk_common.h` | entropy-plane channel ids + `oc_reg_rng` |
| `port/microkit/Makefile` | `rng_driver.elf` + `mk_entropy.o` (vault-only link) |
| `port/microkit/run_qemu.sh` | `-device virtio-rng-device,bus=virtio-mmio-bus.1`; `OC_RNG_DEV` override swaps in `rng-random,filename=...` (health negative boot) |
| `scripts/gen_kat.c` (hardening) | regenerates the embedded KAT vector from the actual construction |
| `tests/test_ent_health.c` (hardening) | host unit tests: synthetic-pool end-to-end, KAT drift guard, mutation test per detector, starvation budget |
| `scripts/health_boot.sh` (hardening) | positive + `/dev/zero` negative boots with transcript assertions |
| `Makefile` (top) | microkit-sim typecheck lines for the two new files; `test_ent_health` in `make test` (links the real `mk_entropy.c` on host) |

## 9. Reproduce

```sh
cd port/microkit
make MICROKIT_SDK=/path/to/microkit-sdk-2.4.0 \
     CROSS=/path/to/aarch64-none-elf/bin/aarch64-none-elf- \
     OQS_INSTALL=/path/to/oqs-install-aarch64-none-elf

# positive: entropy plane live
./run_qemu.sh build/ocasion.img          # -> boot-qemu-aarch64-rng.log lines

# negative: same image, device detached -> vault halts (fail-closed proof)
qemu-system-aarch64 -machine virt,virtualization=on -cpu cortex-a53 -nographic \
  -serial file:boot-qemu-aarch64-norng.log -monitor none -display none \
  -m size=2G -nic none \
  -device loader,file=build/ocasion.img,addr=0x70000000,cpu-num=0
```

In this workspace the exact invocation used `tools/sdk-extract/microkit-sdk-2.4.0`,
`deps/arm-gnu/bin/aarch64-none-elf-` (ARM GNU 13.3.Rel1), and the extracted
QEMU 10.0.13 from `tools/qroot` (see `scripts/setup_env_entropy.sh`).

## 10. DRBG hardening — health tests (closing the §4 deltas)

Scope: FIPS 140-style **startup tests** and **continuous tests** around the
noise source and the DRBG, all fail-closed into the existing halt path
(`ENTROPY FAIL-CLOSED: <reason>` → vault wfe-halts before any key material
can exist). Honest scoping notes: the tests follow SP 800-90B §4 shapes and
the SP 800-90A §11.3 health-test intent, but they are NOT a certification;
the construction itself is unchanged (still not a validated generator);
the tests live in the vault consumer (`mk_entropy.c`), not the driver PD —
the driver stays a byte mover, and on a real SoC the 90B tests would sit
inside the entropy-source IP.

What runs at startup (before the seed fold, so no health-failed byte ever
becomes key material):

1. **Run test** — any 32-byte noise block of 32 identical bytes = stuck
   source (also the W=1 degenerate repetition case).
2. **Repetition test** — two consecutive 32-byte noise blocks equal.
3. **Adaptive proportion test** — rolling 4096-byte window over the raw
   stream; fail when any byte value reaches **45** occurrences. The cutoff
   is computed exactly with the SP 800-90B false-alarm budget (α = 2^-20)
   applied to the whole test — the union over the 256 window values:
   smallest c with `1-(1-tail(c))^256 <= 2^-20` for `X ~ Binom(4096, 1/256)`;
   `tail(45) = 1.986e-9 → P_window = 5.08e-7 <= 2^-20`, while c = 44 still
   exceeds it (1.46e-6).
4. **Construction known-answer test** — the rekey→nonce→expand chain on a
   fixed test context (`key0 = 00..1f`, `fresh = c0..df`, `gen_index =
   0x1000`, domain `KATv1`) must reproduce the embedded 32-byte vector
   (`OC_ENT_KAT_EXPECTED` in `mk_entropy.h`). The vector is generated by
   `scripts/gen_kat.c` from the actual code, and `tests/test_ent_health.c`
   recomputes and compares it — the constant cannot drift silently.

What runs continuously (steady state):

- every 32-byte raw fold block passes run + repetition + APT **before** it
  is folded into the key (the APT window rolls across the whole raw stream,
  startup window included);
- the DRBG keystream is fed through a 32-byte block comparator (carry
  buffer handles unaligned request sizes): two consecutive keystream blocks
  equal would mean a key+nonce repetition — catastrophic → halt, and the
  half-produced buffer is zeroed before the halt.

Verification (all green, 2026-12-24):

- **Host** (`tests/test_ent_health.c`, part of `make test`): 30 checks —
  end-to-end init/random over a synthetic pool, KAT drift guard, and a
  mutation test per detector (identical blocks → repetition halt; 32×0x5a
  → stuck halt; over-cutoff window → APT halt; repeated keystream block →
  detector fires), plus the 1 MiB continuation budget still enforced under
  starvation. Halts are observed via `oc_ent_set_fail_hook()` (host-only
  seam; NULL on target).
- **Target positive** (`scripts/health_boot.sh`, transcript
  `boot-qemu-aarch64-health.log`):
  ```
  [vault-mk] entropy: source=virtio-rng(...), drawn=4096 B (key changes=1, noent=0)
  [vault-mk] entropy health: startup OK (KAT match, 128 raw blocks, APT window 4096 B cutoff 45)
  [vault-mk] oqs selftest: ML-KEM-768 enc/dec PASS, ML-DSA-44 sign/verify PASS
  [vault-mk] entropy health: continuous armed (rep 32B, run 32B, APT 4096B, ks 32B)
  ```
  everything downstream (rate windows, net plane, policy verdicts) still
  green on the health-tested DRBG.
- **Target negative** (`OC_RNG_DEV=/dev/zero` → QEMU `rng-random,filename=
  /dev/zero`, transcript `boot-qemu-aarch64-zerorng.log`): the device plane
  presents its normal 64 KiB fill — of all zeros — and the startup run test
  catches it:
  ```
  [rng-drv]  entropy posted: 65536 B into pool (dropped 0 B, kicks 1, parked 16, errors 0)
  [vault-mk] ENTROPY FAIL-CLOSED: startup: stuck source (32 identical bytes in noise block)
  [vault-mk] vault halts (no fallback entropy is generated, by design)
  ```
  with **zero** `oqs selftest` / `KEM_ENCAP` lines — the halt precedes any
  key material, same contract as the device-detached negative in §5.

Reproduce:

```sh
cd port/microkit && make MICROKIT_SDK=... CROSS=...     # or: make microkit
../../scripts/health_boot.sh build/ocasion.img           # both boots + assertions
# regenerate the KAT vector if the construction ever changes:
#   scripts/gen_kat.c - see its header comment for the compile line
```
