# Vendored sDDF sources (upstream verbatim unless noted)

Source: https://github.com/au-ts/sddf @ commit 94cdb7e3e61b050a87eefc98da912d5a6ee4c5c2
        ("Add assertions to Ethernet driver init ...", main, 2026-12-09)
License: BSD-2-Clause (UNSW). See LICENSES upstream; this vendored subset keeps
         the original copyright headers in each file.

Layout (subset needed for the qemu_virt_aarch64 virtio-net + PL011 drivers):
  drivers/network/virtio/common/{ethernet.c,ethernet.h}   - the net driver
  virtio/transport/mmio.c                                 - virtio-mmio transport
  drivers/serial/uart/{uart.c,uart.h}                     - the PL011 serial driver
  components/serial/{virt_tx.c,virt_tx.h}                 - the serial tx virtualiser
  include/microkit/os/sddf.h                              - sddf_* -> microkit_* shims
  include/sddf/{network,serial,resources,util,virtio,pci} - headers used by the drivers
  util/printf.c                                           - sddf_printf/sddf_dprintf

Patches vs upstream:
  1. drivers/network/virtio/common/ethernet.c - the two config objects
     (`device_resources_t device_resources`, `net_driver_config_t config`)
     were upstream `__attribute__((__section__(...)))` zeroed definitions.
     Ocasion hand-fills them (no sdfgen metaprogram in this build), so they
     are defined with initialisers in ../../pd_eth_glue.c and declared
     `extern` here. No driver logic changed.
  2. drivers/network/virtio/common/ethernet.c - one INFO log line at the
     top of handle_irq() (guarded by DEBUG_DRIVER, compiled out otherwise)
     that prints the ISR status and both used-ring indices. It documents
     real IRQ delivery in the boot log; upstream has no visibility there.
  3. util/printf.c vendored from <sddf>/util/printf.c (same commit).
  4. drivers/network/virtio/common/ethernet.c - the config objects gained a
     `#ifdef OC_ETH_SERIAL_CH` branch in notified(): this PD is ALSO an sDDF
     serial CLIENT, and the tx virtualiser's consumer-signal back-notify lands
     on that channel; it must be swallowed SILENTLY (logging it would recurse:
     log -> serial flush -> back-notify -> log ...).
  5. drivers/serial/uart/uart.c + components/serial/virt_tx.c vendored for the
     serial plane (same commit); the per-PD config objects they expect from
     sdfgen are hand-filled in ../../pd_uart_glue.c / ../../pd_serial_virt_glue.c
     and declared extern here (same pattern as patch 1).
  6. components/serial/virt_tx.c - tx-return/consumer-signal handling matches
     upstream; the [virt-trace] debug prints used during the 2026-12-24 bring-up
     were removed again. Byte-equal to upstream except where patch 5's extern
     declarations replace the section-embedded config objects.
  7. drivers/network/virtio/common/ethernet.c - handle_irq() drains BOTH used
     rings on EVERY interrupt instead of gating on the ISR bits: the ISR
     register is read-to-clear and was observed reading 0x0 on a coalesced or
     late edge while rx_used had already advanced (the ARP reply sat in the
     ring until the next interrupt that never came). The used-ring checks are
     idempotent, so the unconditional drain is behaviour-preserving when the
     ISR bits are honest.
Everything else is byte-identical to upstream.
