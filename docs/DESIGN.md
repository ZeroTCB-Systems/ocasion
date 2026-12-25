# Ocasion design notes

## 1. Goals

Build a real, auditable system with the same architecture as MikroMetalOS
(static protection domains, bounded IPC, policy-gated cross-domain calls,
key-isolated crypto vault, no-malloc data path) while keeping every claim
reproducible from source. Weaknesses are stated, not hidden.

## 2. Protection domains

- Five user PDs (policy, vault, netin, dataplane, appd) + one monitor TCB.
- Each PD is a Linux process with exactly two shm channels (up/down to the
  monitor). There are no PD<->PD channels: mediation is structural, not
  advisory.
- Identity: the monitor knows which ring a message arrived on; a header whose
  `src` disagrees with the ring owner is a spoof attempt and is dropped with a
  log line (test: test_ipc_e2e).
- On the Microkit port the same structure is expressed with channel
  capabilities, which is strictly stronger: each policy PD physically holds
  one capability (to the broker); the sDDF hardware planes add their own
  driver-side channels (see §8).

## 3. IPC: 4KB bounce pages + SPSC rings

`oc_channel` = ring header (64B) + 32 pages x 4096B. Slot k uses page k, so a
page is writable iff `head - tail < slots` (no separate free list). Producers
publish with release stores; consumers with acquire loads. Overflow is
bounded and counted (`dropped`), never unbounded blocking.

Message: 48B header (magic/src/dst/op/len/fields[4]/seq/flags/reserved) +
up to 4048B payload, memcpy'd once per hop (monitor mediation). This is the
same cost model as MikroMetalOS's "4KB IPC bounce pages".

## 4. Policy: loop-free bytecode, deny-by-default

- Rule language v2 (docs/POLICY.md) compiles each rule to OVM bytecode.
- OVM: 8-byte instructions, 8 u32 input fields, 16-slot stack, 1024-step cap,
  forward-only JMPF. Termination is structural; the fuzzer attacks the VM
  with random programs (20k in test_ovm, plus corpus fuzzing).
- Enforcement lives in the monitor TCB. The policy PD runs the same engine
  for audit (every verdict -> audit-*.log) and POLICY_QUERY service.
- Boot is fail-closed: monitor refuses to start on any compile error; until a
  ruleset is installed nothing passes (OC_VERDICT_NO_ENGINE).
- Rate limits: fixed 1s windows per rule in the enforcement engine; over-limit
  yields DENY_RATE.

## 5. Vault PD: key isolation

- ML-KEM-768 keypair generated at boot; shared secrets live only in
  `oc_vault_state.keys[16]`.
- KEM_ENCAP returns (ct, key_id); KEM_DECAPS consumes ct into key_id; SEAL/
  OPEN derive per-purpose subkeys (HMAC-SHA256 labels) and run ChaCha20
  inside the vault; the caller sees only nonce||ct||tag.
- SIGN/VERIFY use ML-DSA-44 (liboqs; Ed25519 was removed upstream in the
  2025-2026 NIST transition, ML-DSA is the successor standard).
- All symmetric primitives (SHA-256/HMAC/ChaCha20) are self-contained and
  malloc-free; HMAC uses streaming SHA-256. Verified against NIST vectors
  (tests/test_vault.c).

## 6. Data plane

- In-place parse with strict bounds: Ethernet, IPv4 (IHL, checksum, totlen),
  UDP (ulen) and TCP ports. Any inconsistency => drop, counted.
- Two filter layers on purpose: policy (allow netin->dataplane FRAME_IN
  14..1514) and dataplane (only UDP dport 7777 is delivered to appd). The
  demo shows both firing.
- Reply path: appd UDP_SEND -> dataplane rebuilds the frame (MAC cache from
  the last inbound frame in sim mode) -> FRAME_OUT -> netin writes to TUN or
  prints in sim sink.

## 7. Testing strategy

| Layer | What | Where |
|---|---|---|
| Unit | ring FIFO/wrap/full/concurrent; OVM semantics + validation + 20k random programs; policy verdict table + rate + fail-closed; dp parse/build + malformed inputs; fault semantics; SHA-256/HMAC vectors; full vault ops | tests/test_*.c |
| BDD | security scenarios written as Given/When/Then, executed against the real engine | tests/spec/baseline.spec, tests/bdd/bdd_runner.c |
| E2E | real cross-process IPC with forked PD process, verdict accounting, reply routing | tests/test_ipc_e2e.c |
| Sanitizers | whole tree rebuilt with ASan+UBSan, tests run under them | make san |
| Fuzz | dp parser, OVM, policy compiler via standalone mutation fuzzer (corpus-seeded) and libFuzzer harnesses when clang exists | fuzz/ |
| Fault injection | deterministic points (once/always/prob) at vault busy, ring behavior; demo shows fail-safe result | src/core/fault.c |
| Live demo | monitor + 5 PDs, 4 sim frames (allow / tcp deny / oversize deny / port filter), 230-frame rate burst, 20k PING bench, vault roundtrip, audit trail | demo.sh |

## 8. Microkit port (real, boots, verified)

See port/microkit/README.md. The port is no longer an attempt: the image is
assembled with the official Microkit 2.4.0 SDK and boots under QEMU with
**13 protection domains** — the five policy PDs of this design plus the
sDDF infrastructure planes: a vendored upstream virtio-net driver whose
single client is the `netcopy` rx copy component (per-client private
memory for `netin`, the policy path, and `nettap`, an rx-only mirror), a
timer driver/server pair (rate windows advance on ticks — no PD reads the
hardware counter for policy), a virtio-rng driver feeding a health-tested
SHA-256/ChaCha20 DRBG behind the vault, and the PL011 serial plane that
carries the audit transcript in every SDK config (release included). The
vault links cross-compiled liboqs (ML-KEM-768 + ML-DSA-44); the four
policy leaf PDs are broker CHILDREN, so their faults restart/quarantine
under the broker's crash policy — proven on the wire.

Verification: the transcript-driven BDD suite (`tests/bdd/bdd_qemu.c`, 11
scenarios incl. the multi-client fan-out and crash-containment guards), a
boot log per plane, release/benchmark configs asserted live (12/12
markers), and the fail-closed negative boots (no RNG device, stuck noise
source). Open (PORT_NOTES §3 residuals): IOMMU/TPM hardware trust root,
fault routing for the sDDF infra PDs, and MAC demux + N-client tx
arbitration for a second ACTIVE net client.

## 9. Known limits (by design, stated)

- Linux process isolation is weaker than seL4 kernel isolation: a kernel
  compromise, a root compromise, or a shared-memory TOCTOU outside our rings
  is out of scope.
- The monitor is a TCB; no formal proof of its correctness (OVM's structural
  termination is the only machine-checked-ish property, enforced by bounds).
- One dataplane "session" (MAC cache) - enough for the demo, not a router.
- Rate windows: wall-clock seconds on the host; on Microkit they advance on
  timer-server notification ticks (sDDF-shaped timer_driver + timer_server
  PDs; the driver PD is the only reader of the hardware counter).
