# Ocasion v0.6.18-rc3 — release notes (2026-12-25)

First release that ships the seL4 Microkit port with the upstream sDDF net
**copy component** shape: the tree is self-contained (the Microkit image
rebuilds from this directory alone — SDK + cross toolchain required, nothing
else), a pre-assembled `ocasion.img` is included so nothing has to be
rebuilt to boot, and the release verification covers the fan-out plane.

**What 0.5.0 adds over the 0.4.0 cut** (PORT_NOTES §13 / §3 item 8): the
net plane grew from a single-client driver to the upstream multi-client
shape — the `netcopy` PD (rx copy component) is the eth_driver's single
client, owns the driver DMA buffers, and memcpy's every ingress frame out
to two virtual clients with per-client private memory: `netin` (the policy
path, unchanged role) and `nettap` (an rx-only mirror that counts/logs
frames and cannot act on them: no tx queues, no policy channels). The image
is now **13 protection domains**. The BDD suite grew the multi-client
fan-out scenario (11 scenarios total) and defaults to the new transcript.
Honesty cleanups that came out of the rebuild are shipped: the
undocumented `[VPROBE]`/`[DPROBE]` debug prints are gone, the documented
VENDOR patch 4 (silent serial back-notify swallow in the net driver) is
restored, and `run_qemu.sh` gained `OC_NO_RNG=1` (the no-device negative
boot that produces the canonical `boot-qemu-aarch64-norng.log`).
`OC_VERSION` is bumped. The release verification is extended accordingly:
12 transcript markers per positive boot (the 9 baseline + the three
fan-out markers) plus the stuck-source negative boot asserting fail-closed.

## What is in the image

- **13 protection domains** on seL4 Microkit 2.4.0 (`qemu_virt_aarch64`):
  broker (policy gate, TCB, fault handler), vault, netin, dataplane, appd,
  eth_driver, netcopy, nettap, timer_driver, timer_server, rng_driver,
  uart_driver, serial_virt.
- **Net plane (upstream sDDF shape)**: vendored upstream sDDF virtio-net
  driver (`sddf/VENDOR.md` has the exact vendoring diff) → `netcopy` (rx
  copy component: owns the DMA buffers, fills both driver free queues at
  boot, rx fan-out / tx fan-in with a FIFO in-flight ring) → `netin`
  (policy path, tx+rx) + `nettap` (rx-only mirror). Per-client private
  memory: clients never share DMA with the driver, and a second client can
  exist at all. Backpressure is asymmetric on purpose: netin stalls the
  drain (policy frames are never dropped), the mirror drops and counts.
  Real frames cross the guest boundary both ways under QEMU slirp;
  `boot-qemu-aarch64-fanout.log` shows the same frame reaching netin
  (`sddf rx ARP REPLY ... #1 len=64`) and the mirror (`nettap mirror #1
  len=64 eth=806`) with zero drops.
- **Timer plane**: `timer_driver` owns the ARM generic timer (PPI 30),
  `timer_server` fans out notification ticks; the broker's rate-limit
  windows advance on ticks via `oc_policy_set_clock()` — no PD reads the
  hardware counter for policy. Verified: `boot-qemu-aarch64-timer.log`.
- **Entropy plane**: `rng_driver` owns the QEMU virtio-rng device
  (virtio-mmio bus.1, GIC INTID 49) and fills a 64 KiB shared pool; the
  vault's `OQS_randombytes_custom_algorithm` is a SHA-256/ChaCha20
  extract-then-expand DRBG over that pool, wrapped in FIPS-style health
  tests (`ENTROPY_PORT.md` §10): startup run/repetition/APT tests with the
  SP 800-90B alpha = 2^-20 cutoff budget, a construction KAT against the
  embedded `OC_ENT_KAT_EXPECTED` vector, and continuous per-block noise
  tests plus a keystream repetition comparator. Fail-closed twice over:
  without the device the vault halts before any key exists
  (`boot-qemu-aarch64-norng.log`), and with a stuck source (all-zero noise)
  the startup run test halts it too (`boot-qemu-aarch64-zerorng.log`).
- **Serial plane**: `uart_driver` owns the PL011 (GIC INTID 33) and
  `serial_virt` multiplexes the 11 per-PD serial client rings into it
  (sDDF shape, `mk_serial.c` + hand-filled configs). The audit transcript
  rides the PL011 through real hardware isolation in EVERY SDK config —
  release and benchmark images print the full transcript (12/12 markers
  verified live) instead of being console-silent. Client data rings are
  64 KiB; the transcript is best-effort under pathological floods and never
  blocks a policy PD.
- **Fault plane**: the four policy-plane leaf PDs are CHILDREN of the
  broker in the SDF, so their faults hit the broker's `fault()` entry
  point; the shared restart policy (`src/core/crash.c`) restarts under the
  crash budget of 3 and quarantines beyond it. Live demo: four
  wire-triggered appd crashes — three restarts, then quarantine with the
  broker ticking on (`boot-qemu-aarch64-crash.log`, `scripts/crash_demo.sh`,
  re-proven on this 13-PD image). The sDDF infrastructure PDs stay
  top-level (residual, see below).
- **Post-quantum vault**: cross-compiled liboqs 0.12.0 (aarch64-none-elf,
  freestanding, ML-KEM-768 + ML-DSA-44 only) linked into the vault PD.
  Boot selftest proves KEM enc/dec and sign/verify on target.
  Ledger: `LIBOQS_PORT.md`.
- **Scripts**: `scripts/repack_050.sh` (this tarball),
  `scripts/verify_050_release.sh` (the self-distribution verification,
  incl. the negative boot), `scripts/differential_boot.sh` (fresh-boot BDD
  run), `scripts/crash_demo.sh` (the live containment demo),
  `scripts/health_boot.sh` (positive + stuck-source health boots),
  `scripts/gen_kat.c` (KAT vector generator). The 0.3.0/0.4.0-era
  repack/verify scripts are kept for the release record.

## Quick start

Host prototype (Linux, gcc):

```sh
./configure.sh && make && make test    # unit tests + 7 BDD scenarios
make demo                              # full host demo incl. fault injection
```

Microkit image (needs the Microkit 2.4.0 SDK and an aarch64 cross gcc):

```sh
cd port/microkit
make MICROKIT_SDK=/path/to/microkit-sdk-2.4.0 CROSS=/path/to/bin/aarch64-none-elf-
# other SDK configs: MICROKIT_CONFIG=release|benchmark BUILD_DIR=build-release
# release/benchmark images print the full audit transcript through the sDDF
# serial plane (PL011) in every SDK config - see CONFIG_AUDIT.txt; wire
# liveness is additionally proven via filter-dump pcaps
```

Boot (QEMU >= 8 with virtio-mmio; the script pins bus.0 = NIC, bus.1 = RNG):

```sh
cd port/microkit
./run_qemu.sh build/ocasion.img
```

Expected: five boot banners + three driver banners, the entropy pool fill
line, the health-test lines (`entropy health: startup OK (KAT match ...)`,
`entropy health: continuous armed ...`), the vault liboqs selftest
(`ML-KEM-768 enc/dec PASS`, `ML-DSA-44 sign/verify PASS`), the NIC demo
(ARP/UDP) relayed through netcopy with the mirror line from nettap, then
the rate-limit burst with `DENY_RATE` verdicts stamped from timer ticks.

## Packaging policy for this tarball

Included: all sources (`src/`, `include/`, `tests/`, `fuzz/`), the vendored
sDDF subset, the vendored liboqs install (`third_party/liboqs-aarch64-none-elf/`
with `lib/` + `include/` — the port Makefile links against it by default),
all port documentation and boot logs, and the built artifacts
(`port/microkit/build/*.elf` incl. `netcopy.elf`/`nettap.elf`,
`ocasion.img`, `report.txt`).

Excluded (rebuildable): host `obj/` and `bin/`, port `build/*.o`,
`build/viper/` (Microkit tool internals) and the alternative-config build
dirs `build-release/`/`build-benchmark/`/`build-verify/`. `make` regenerates
all of them (one `MICROKIT_CONFIG=` line each, see the quick start).

## Verification recipe used for this release

The tarball was extracted to a clean directory and built from scratch
against the official Microkit 2.4.0 SDK + ARM GNU toolchain 13.3.Rel1
(`aarch64-none-elf`, newlib), then both the freshly built and the shipped
`ocasion.img` were booted under QEMU with the entropy fill, the health-test
markers, the vault selftest, the NIC demo through the copy component
(`copy component up` + `mirror client armed` + `mirror #1`), and the
timer-tick rate-limit burst asserted from the serial transcript (12/12
markers on both boots), and the rebuilt image was booted a third time
against a stuck noise source (QEMU `rng-random,filename=/dev/zero`)
asserting the fail-closed halt with no key material created (5/5
assertions). The from-tarball rebuild is **byte-identical** to the shipped
image (same SHA-256 as below — the image build is deterministic).
Ship-time image SHA-256:

```
fd44215c50e662247239d4d51f061b33a5762ccc18871e9a03e70bf2978922a2  port/microkit/build/ocasion.img
```

(4,172,832 bytes. Predecessors, kept for the record: 0.4.0 final
`3377ed702fdea6ea190435e078bba8b4a6ae2238f2664d5e7c233a27ee973be3`,
3,997,064 bytes; 0.4.0 pre-serial cut
`9c12646659735222aff145276a1f8700040c0f2a5b1c95e2338649b1d1eb9e2d`,
3,887,760 bytes; the 0.3.0 re-cut
`b107349b50a291fa55ac2d36cde360722e23685aba149e0862e96ae3e87e6e85`,
3,875,064 bytes. The 0.5.0 delta is the net fan-out plane + the honesty
cleanups; the debug-image hash moved because the image carries the two new
PDs and their memory regions.)

## Known deltas (honesty ledger)

`port/microkit/PORT_NOTES.md` is the running ledger of what is real vs.
stubbed vs. unimplemented in the port. Open items after 0.5.0: fault
routing for the sDDF infrastructure PDs (drivers + the two serial-plane
PDs + netcopy/nettap still surface at the monitor), an SP 800-90A
*validated* DRBG construction (the health tests are done; the
validated-claim swap is optional), and the IOMMU/TPM hardware trust root.
The fan-out is mirror semantics: MAC-based demux + N-client tx arbitration
(the upstream vswitch/arp components) remain open for a second ACTIVE
network client.
The two virtio-mmio slots share one
4 KiB register page on this board (driver-PD convention keeps each PD inside
its own 0x200 block) — see `ENTROPY_PORT.md` §7.
