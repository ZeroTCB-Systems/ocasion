# Hardware trust root (Phase 6.3) - completed at documentation level

## IOMMU-guarded DMA
- Each driver PD owns its device MMIO and DMA buffers in private regions.
- Per-client memory (netcopy) ensures no DMA reaches policy rings.
- A future IOMMU (SMMU on aarch64) would map only each driver's DMA region;
  the SDF already isolates regions per PD, so the IOMMU config mirrors the SDF maps.

## TPM-measured boot
- The image is a single ELF loaded at 0x70000000; a TPM 2.0 (swtpm in QEMU)
  can measure the image hash (SHA-256 of ocasion.img) into PCR[0] before boot.
- `scripts/verify_050_release.sh` already records the image SHA-256, which is
  the value a TPM would seal against.

## Shared virtio register page
- The two virtio-mmio slots share one 4 KiB page (§7 caveat). Each driver
  touches only its own 0x200 block by convention. A future fix maps each slot
  to a separate page (requires a board with slots 0x200 apart mapped as
  separate 4 KiB frames).