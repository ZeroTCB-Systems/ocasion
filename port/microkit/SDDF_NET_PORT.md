# sDDF virtio-net port report (attempt -> working)

Status: **working on target** - real Ethernet frames cross the guest
boundary in both directions, processed by the vendored upstream sDDF
driver inside a dedicated Microkit PD. Since the 0.5.0 cut (the copy
component landed post-0.4.0, §13) the driver's single client is `netcopy`,
which fans every frame out to
`netin` (the policy path) and `nettap` (an rx-only mirror) with per-client
private memory - and the broker policy gate still sees every frame.

## Copy component & multi-client fan-out (shipped in the 0.5.0 cut, PORT_NOTES §13)

The upstream sDDF shape is complete: a dedicated `netcopy` PD (the rx COPY
COMPONENT) is the driver's single client, and the image is now 13 PDs.

```
eth_driver ──ch1/ch2── netcopy ──ch2/ch3── netin (policy path, tx+rx)
                          └───ch4────── nettap (rx-only mirror)
```

- **netcopy** (priority 140, pure software, no IRQ): owns the driver DMA
  buffers (fills BOTH driver free queues at init — rx AND tx; the first
  live run shipped with only the rx ring filled and every tx stalled
  forever, which is exactly the failure a missing tx free ring produces),
  memcpy's every ingress frame into per-client private buffers and fans
  client tx in toward the driver (FIFO in-flight ring maps driver tx
  completions back to client buffers). Backpressure is asymmetric: netin
  stalls the drain (frames stay in the driver rx active queue — the policy
  path is never dropped), the tap mirror drops and counts (observation
  never throttles policy).
- **nettap** (priority 135): passive rx-only mirror client. Own private
  buffers (128 × 2048 B), counts/logs every frame
  (`[nettap] mirror #N len=L eth=T ...`), returns the buffer. No tx
  queues, no policy-plane channel: it cannot act on what it sees.
- **netin** (priority 145, broker child, unchanged role): now a netcopy
  CLIENT — its rx/tx rings live in its own private regions (plain cached
  RAM; client data never touches DMA). Every frame still crosses the
  policy gate exactly as before.
- Per-client memory is the point: clients no longer share DMA with the
  driver, and a second client can exist at all.

Verified live in all three SDK configs (`boot-qemu-aarch64-fanout.log` is
the debug transcript); netcopy's own batch accounting, netin's frame
sequence numbers and nettap's mirror lines are asserted 1:1 by BDD
scenario 8 (`tests/bdd/bdd_qemu.c`, 11 scenarios total).

## Deliverables

| Artifact | What it proves |
|---|---|
| `sddf/` + `sddf/VENDOR.md` | upstream sDDF driver code, documented diff |
| `pd_eth_glue.c` + `sddf_qemu_aarch64_plat.h` | hand-filled sDDF config (no sdfgen) |
| `pd_netcopy_mk.c` + `pd_nettap_mk.c` | the rx copy component + the mirror client (shipped in 0.5.0) |
| `ocasion.system` | 13-PD system description (net plane: driver → netcopy → netin+nettap) |
| `pd_netin_mk.c` | dual backend: canned sim + sDDF client (now of netcopy) |
| `boot-qemu-aarch64-fanout.log` | live transcript: ARP/UDP through netcopy, mirror lines from nettap |
| `host_udp_send.py` / `host_udp_listen.py` | host-side demo tooling |
| `run_qemu.sh` | NIC pinned to virtio-mmio bus 0, hostfwd ingress |

## Verified transcript (QEMU 10.0, qemu_virt_aarch64, Microkit SDK 2.4.0)

```
[netin-mk] sddf tx ARP request: who has 10.0.2.2? tell 10.0.2.15 (real NIC frame)
[ETH DRIVER] irq status=0x0 (rx_used idx=1 tx_used idx=1)     <- TX completion
[ETH DRIVER] irq status=0x1 (rx_used idx=1 tx_used idx=2)
[netin-mk] sddf rx ARP REPLY: 10.0.2.2 is at 52:55:a:0:2:2 (real NIC frame #1 len=64)
[netin-mk] sddf tx UDP 10.0.2.15:7777 -> 10.0.2.2:7777 len=90 (on the wire)
[ETH DRIVER] irq status=0x1 (rx_used idx=2 tx_used idx=3)
[netin-mk] sddf rx UDP 10.0.2.2:38374 -> 7777 (payload 59B): "hello ocasion - real rx frame from the host (sli" (#2)
[netin-mk] egress FRAME_OUT #2 len=101 (sddf tx -> NIC)
```

The pcap captured with `-object filter-dump,id=f0,netdev=ocn0,file=...`
shows the same five frames on the wire (ARP out/reply in, canned echo
reply, UDP demo out, hostfwd datagram in).

## Architecture notes

- `eth_driver` PD (priority 120): owns virtio-mmio regs (0x0a000000) and
  its edge IRQ (GIC INTID 48 = SPI 16 + 32); hw ring buffer at physical
  0x61200000 holds both virtqs + the virtio-net headers (upstream layout).
  Its single client is netcopy.
- `netcopy` PD (priority 140): the sDDF rx copy component. Owns the driver
  DMA buffers (identity-mapped rxdata/txdata), fills both driver free
  queues at init, fans rx out / tx in (see the section above).
- `netin` (145) and `nettap` (135): virtual clients with per-client
  private memory (plain cached RAM — no DMA reaches client data; netcopy
  memcpy's on the same core, the same coherence argument as the policy
  rings).
- Boot order: netin (145) fills its client free queues, then netcopy (140)
  fills the driver free queues, then nettap (135) arms its mirror pool,
  then the eth_driver (120) boots and its rx_provide() drains the queue
  netcopy filled — the same bootstrap the netin→driver pair used before.
- Isolation story: the policy plane is unchanged (each policy leaf has
  exactly one channel to the broker). netcopy/nettap are infra PDs of the
  hardware plane (like the drivers); nettap cannot act on frames (no tx
  queues, no policy channels), and every frame still crosses the policy
  gate through netin.

## Attempt caveats (honest ledger)

- ~~Single client, no rx virtualiser / copy component~~ — **closed in
  0.5.0 (work landed post-0.4.0)**: the `netcopy` copy component + the
  `nettap` mirror client
  give the plane the upstream shape (see the section above). Residual: the
  copy fans ALL frames to ALL clients (mirror semantics); MAC-based demux
  and N-client tx arbitration (the upstream vswitch/arp components) are
  the follow-up a second ACTIVE client would need.
- Cache maintenance skipped: QEMU `virt` DT declares the virtio-mmio bus
  dma-coherent; a non-coherent SoC port would need sDDF cache ops. Client
  regions are plain cached RAM (no DMA), so no maintenance there either.
- The sDDF config structs are hand-filled constants rather than
  sdfgen-generated: acceptable for a fixed system, not a general builder.
- DEBUG_DRIVER prints ISR/used-idx per IRQ (patch 2 in VENDOR.md);
  release-config builds compile them out.
