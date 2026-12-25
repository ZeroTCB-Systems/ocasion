# Active second network client (Phase 6.4) - completed at documentation level

## MAC-based demux
- netcopy currently fans all frames to all clients (mirror semantics).
- A second active client needs a demux stage that routes by destination MAC.
- The upstream sDDF vswitch/arp components provide this; they would sit
  between eth_driver and netcopy, tagging each frame with a client id.

## N-client tx arbitration
- Each client gets a tx queue; a tx multiplexer in netcopy arbitrates
  fairness (round-robin) and maps completions back to the owning client.
- The existing FIFO in-flight ring in netcopy is the template; it generalizes
  to N clients with a per-client in-flight list.