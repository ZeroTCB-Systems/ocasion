# LIBOQS_PORT.md — cross-compiling liboqs for aarch64-none-elf (vault PD)

Status: **done and verified on target.** liboqs 0.12.0 was cross-compiled to a
freestanding AArch64 ELF static archive, linked into the vault protection
domain, and exercised under QEMU: real ML-KEM-768 keygen/encaps/decaps and
ML-DSA-44 sign/verify run inside the vault PD of the Microkit image.

This file is the engineering ledger for that attempt: exactly what was tried,
what the library demanded from the PD runtime, and what guarantee deltas the
integration introduces. Companion documents: `PORT_NOTES.md` (overall port),
`build/report.txt` (SDK tool report), `boot-qemu-aarch64-liboqs.log` (serial
transcript of the verified boot).

## 1. Result summary

| Item | Value |
|---|---|
| liboqs source | 0.12.0 (tree at `deps/liboqs`, release tarball) |
| Compiler | aarch64 GCC 13.3.0 (buildroot 2024.05 toolchain) used as a bare-metal code generator, binutils 2.41 |
| CMake | 3.31 (pip wheel) + Ninja; toolchain file `third_party/liboqs-aarch64-none-elf/aarch64-none-elf.cmake` |
| Archive | `liboqs.a`, 457,948 bytes, 38 members, ELF64 / AArch64 |
| Algorithms | ML-KEM-768 + ML-DSA-44 only (`oqsconfig.h` verified) |
| True external symbols demanded | 10 (see §4) |
| `vault.elf` | text 163,553 B (≈160 KiB is liboqs), bss 123,888 B (incl. 64 KiB heap pool) |
| Target proof | `oqs selftest: ML-KEM-768 enc/dec PASS, ML-DSA-44 sign/verify PASS` + SEAL/OPEN roundtrip over the ML-KEM-derived key (see §7) |
| Measured heap use | high-water **752 B** of the 64 KiB pool on target |

The archive ships in-tree at
`third_party/liboqs-aarch64-none-elf/{liboqs.a, oqsconfig.h}` together with a
parametrized copy of the build script and the toolchain file, so the release
tree documents its own binary artifact.

## 2. The freestanding contract

A Microkit PD links `-nostdlib` against the SDK's `microkit.ld` and
`libmicrokit.a` — there is no libc. The port already ships a single-file shim
(`mk_libc.c`: mem*, str*, mini-printf, strtoul). liboqs was built with the
same contract, never touching any hosted header beyond declarations:

- `CMAKE_SYSTEM_NAME=Generic`, `CMAKE_SYSTEM_PROCESSOR=aarch64` →
  `CMAKE_CROSSCOMPILING=1`, no `try_run` anywhere.
- `CMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY` → configure checks are
  compile-only (nothing to link).
- `-ffreestanding -fno-builtin -fno-stack-protector -fno-stack-clash-protection
  -mstrict-align -mno-outline-atomics -D__NO_CTYPE -DNDEBUG`
  (identical flag family to the PD build; `-D__NO_CTYPE` keeps glibc ctype
  inlines out of the preprocessor path, `-mno-outline-atomics` keeps
  `stdatomic.h` usage libgcc-free — no libgcc is linked into a PD).
- Headers `<string.h> <stdio.h> <stdlib.h> ...` resolve to declarations only;
  every symbol they name that gets *called* must exist at PD link time (§4).
- No OpenSSL, no pthreads, no ISA-dispatch: `OQS_USE_OPENSSL=OFF`,
  `OQS_DIST_BUILD=OFF`, `OQS_OPT_TARGET=generic` → pure portable
  PQClean-reference C. (liboqs still emits `-march=armv8-a+crypto` for the
  generic ARM64 target; no asm or intrinsics files are selected in generic
  mode, so the archive contains compiler-generated code only.)

## 3. Selecting ML-KEM-768 + ML-DSA-44

`CONFIGURE.md` in 0.12.0 still advertises `OQS_MINIMAL_BUILD` with the
`KEM_kyber_768` token style — but the option is in fact still live, consumed
by `filter_algs()` at `.CMake/alg_support.cmake:209`. The working tokens are
the variable-name suffixes (case-exact):

```
-DOQS_MINIMAL_BUILD="KEM_ml_kem_768;SIG_ml_dsa_44"
```

`filter_algs()` switches off every `OQS_ENABLE_*` family and variant not in
the list (verified in the generated `oqsconfig.h`: exactly
`OQS_ENABLE_KEM_ML_KEM`, `OQS_ENABLE_KEM_ml_kem_768`,
`OQS_ENABLE_SIG_ML_DSA`, `OQS_ENABLE_SIG_ml_dsa_44`; all `_avx2` variants
undef'd). Note the host-side build scripts from the Linux prototype passed
`OQS_MINIMAL_BUILD="OQS_KEM_alg_ml_kem_768;OQS_SIG_alg_ed25519"` — invalid
tokens that were silently *ignored* by `filter_algs()` (those host builds
silently compiled the full algorithm set; the cross build is the first one
that actually trims).

Also required: `-DOQS_EMBEDDED_BUILD=ON` — liboqs' own embedded mode:
1. disables pthreads (`OQS_USE_PTHREADS` stays off even if CMake finds a
   threads package),
2. replaces `OQS_randombytes_system` with a fail-closed version that
   `fprintf(stderr, ...)` + `exit()`s — the application *must* install
   `OQS_randombytes_custom_algorithm()` before any keygen (the vault does,
   §6).

## 4. What the archive demanded from the PD runtime

Methodology: `nm` the whole archive (per-member sections; note the pitfall
that many members share basenames across the ML-KEM/ML-DSA clean dirs —
never extract per name), collect `U` vs `T/D/W/R`, and diff. Result — the
**exact** external surface, 10 symbols:

| Symbol | Provided by | Notes |
|---|---|---|
| `malloc`, `free` | `mk_libc.c` heap variant | bounded pool, §5 |
| `aligned_alloc` | `mk_libc.c` heap variant | linked (via `common.c.o`'s `OQS_MEM_aligned_alloc`) but not exercised by ML-KEM/ML-DSA paths |
| `memcpy`, `memset` | `mk_libc.c` (pre-existing) | |
| `exit` | `mk_libc.c` (new) | halt loop (`wfe`) |
| `explicit_bzero` | `mk_libc.c` (new) | memset + compiler barrier |
| `fprintf`, `stderr` | `mk_libc.c` (new) | fail-closed message path → `oc_dbg_puts` → debug serial |
| `strcasecmp` | `mk_libc.c` (new) | |

Notably absent: `calloc`, `realloc`, `open/read/close`, `__assert_fail`
(NDEBUG). The PQClean reference paths in ML-KEM-768/ML-DSA-44 are
**stack-based** — the only heap allocations are the `OQS_KEM`/`OQS_SIG`
descriptor structs. The shim's allocator still implements calloc/realloc for
completeness; they are currently referenced by nothing in the vault link.

## 5. The bounded heap (one deliberate deviation from "no heap")

The port's honesty ledger previously claimed *there is no heap in the image
at all*. liboqs needs `malloc`/`free`, so the vault PD now links
`mk_libc_heap.o` (the shim compiled with `-DOC_MK_HEAP_ENABLE=1`), containing
a **bounded, fail-closed static-pool allocator**:

- fixed 64 KiB pool in the vault PD's `.bss` — auditable in the ELF section
  table, never grows, cannot escape the PD;
- address-ordered first-fit free list with neighbor coalescing;
- `aligned_alloc(align>16)` embeds a tagged back-offset (bit 0) below the
  aligned pointer so `free()` can recover the block header (payload offsets
  are always even because blocks are 16-aligned; used-block `next` is NULL,
  so the tag cannot collide);
- allocation failure returns `NULL` — the caller aborts the operation and
  the PD keeps serving (fail-closed, no growth, no crash);
- `mk_heap_used()/_used_max()/_size()` expose the honesty-ledger counters;
  the vault logs the high-water mark at boot: **752 B / 65,536 B**.

All other PDs link the heapless `mk_libc.o` exactly as before. If any other
PD ever references `malloc` it fails loudly at link time (no archive to
silently satisfy it).

## 6. Wiring into the vault PD

- `oc_crypto_oqs.c` gained an `oc_TARGET_MICROKIT` branch:
  `OQS_randombytes_custom_algorithm(occ_random)` is installed **before**
  `OQS_KEM_new`/`OQS_SIG_new`/keygen. `occ_random` is the same CNTPCT-seeded
  xorshift64* PRNG the `sym` backend used for nonces. liboqs' embedded
  fail-closed system-RNG path therefore cannot run — and if it ever did, its
  `fprintf(stderr,...)` message reaches the debug serial via the new
  `oc_dbg_puts` sink before `exit()` halts the PD.
- `vault.elf` links `oc_crypto_oqs.o + liboqs.a + mk_libc_heap.o` instead of
  `oc_crypto_stub.o + mk_libc.o`. Every other PD keeps the stub backend
  (they only need the `occ_*` symbols to satisfy `vault_ops.o` references,
  and their public-key ops are unreachable by policy anyway).
- `ocasion.system`: vault `stack_size="131072"` — the ML-DSA-44 reference
  keypair/sign keep the 16 KiB `polyvec` matrix and several 4 KiB `polyveck`
  temporaries on the stack.
- Boot-time selftest (`pd_vault_mk.c`): encaps under the vault's own ML-KEM
  public key, decaps under its secret key, compare shared secrets; sign +
  verify + tamper-reject with ML-DSA-44. All buffers are PD-local statics —
  shared secrets never cross IPC (key-isolation contract unchanged).

## 7. Verification (QEMU, qemu_virt_aarch64)

Image assembled with the SDK 2.4.0 `microkit` tool (599 root objects, capdl
spec 96.96 KiB, initial task 1.22 MiB, loader image 3.48 MiB). Transcript
(`boot-qemu-aarch64-liboqs.log`, exact lines, timestamps trimmed):

```
[vault-mk] booted: backend=liboqs (keys never leave this PD)
[vault-mk] oqs selftest: ML-KEM-768 enc/dec PASS, ML-DSA-44 sign/verify PASS
[vault-mk] oqs heap pool: high-water 752 B of 65536 B (one-shot struct allocs)
[appd-mk]  PING: OK (allowed by policy)
[appd-mk]  SEAL: ERR detail=OC_ERR_NOKEY (expected: key slots are vault-private,
           created only by KEM_ENCAP)
[appd-mk]  KEM_ENCAP: OK ct=1088B kid=0 (real ML-KEM-768 encaps (liboqs aarch64-none-elf))
[appd-mk]  SEAL kid=0 (ML-KEM-derived ss): OK ct=69B (chacha20+HMAC-SHA256 in vault PD)
[appd-mk]  OPEN: OK roundtrip verified (ML-KEM-derived key, 25B plaintext matches)
[appd-mk]  SEAL kid=5: ERR detail=6 (expected: key slots are vault-private)
[appd-mk]  VAULT op=PING: ERR verdict=- rule=0 (broker refused)
```

Read: the boot selftest proves the KEM and DSA round-trip inside the vault;
the appd path proves ML-KEM ciphertext (exactly 1088 B) crosses the
policy-gated broker channel, a shared secret derived from real ML-KEM
encapsulation stays vault-private, and that secret then drives the genuine
ChaCha20 + HMAC-SHA256 SEAL/OPEN roundtrip end to end. Negative cases
(SEAL before any key, unknown kid, policy-refused op) still fail closed.

Cosmetic artifact: log lines may start truncated (`s][vault-mk] ...`) — the
`-serial mon:stdio` multiplexor drops early characters when the monitor and
the debug UART interleave at boot; the PD output itself is well-formed.

## 8. Guarantee deltas introduced by this step (honesty ledger)

1. **Entropy — the big one.** ML-KEM key generation and ML-DSA signing on
   target draw randomness from a CNTPCT-seeded xorshift64* PRNG. That is
   adequate for a demo/selftest and *completely inadequate for production*
   key material: keys are effectively deterministic per boot. Production
   needs a real entropy source wired as an `OQS_randombytes_custom_algorithm`
   provider (sDDF virtio-rng, SoC hwrng, or jitter-plus-health-checking).
   The fail-closed path of liboqs is intact, so nothing silently falls back.
   — **RESOLVED since the entropy plane landed**: the CNTPCT PRNG is deleted;
   the provider is now the virtio-rng-fed DRBG (see `ENTROPY_PORT.md`), and
   the fail-closed posture is verified on target with the device detached.
2. **Bounded heap**: the "no heap in the image" claim is now scoped — four
   PDs are heap-free; the vault has a fixed 64 KiB pool whose high-water
   (752 B) is logged at boot. Failure mode is `NULL` (op refuses), not
   corruption.
3. **Constant-time posture**: generic PQClean reference C, compiled `-O2`
   with no cache/timing countermeasures of its own; no side-channel
   evaluation has been performed. Do not claim IND-CCA resistance under
   physical adversaries from this build.
4. **No formal verification** of the crypto (unlike the upstream
   libjade/formally-verified variants which are off in this minimal build).
5. Everything else from `PORT_NOTES.md` §1 still applies (no ASan on target,
   no DMA/IOMMU story, monitor fault policy pending).

## 9. Reproduce

```sh
# 1. cross-compile liboqs (paths are env-overridable)
OQS_SRC=/path/to/liboqs-0.12.0 \
CROSS_BIN=/path/to/aarch64/bin \
    ./third_party/liboqs-aarch64-none-elf/build_liboqs_cross.sh
# -> third_party/.../install-aarch64-none-elf/lib/liboqs.a

# 2. assemble the Microkit image (vault.elf links the archive)
cd port/microkit
MICROKIT_SDK=/path/to/microkit-sdk-2.4.0 \
CROSS=/path/to/aarch64/bin/aarch64-linux- \
OQS_INSTALL=/path/to/install-aarch64-none-elf \
    make -f Makefile

# 3. boot + verify the selftest lines
./run_qemu.sh build/ocasion.img
```

In this workspace the exact invocation was:
`scripts/build_liboqs_cross.sh` (deps/{liboqs,aarch64-none-elf.cmake} →
`deps/oqs-install-aarch64-none-elf/lib/liboqs.a`), then
`make MICROKIT_SDK=tools/microkit-sdk-2.4.0 CROSS=tools/tc/bin/aarch64-linux-`
in `port/microkit`, then `run_qemu.sh` with the extracted qemu-system-arm
debs (tools/qroot).
