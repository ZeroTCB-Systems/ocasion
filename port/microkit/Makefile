# Ocasion on seL4 Microkit - real-SDK image assembly.
#
# Cross-compiles every PD against the official Microkit SDK header/lib and
# assembles ocasion.img with the SDK's `microkit` tool (verified against
# SDK 2.4.0). Layout and flags follow the SDK example Makefile
# (example/hello), with the GCC (non-LLVM) path.
#
# Usage:
#   make MICROKIT_SDK=/path/to/microkit-sdk-2.4.0 CROSS=/path/to/bin/aarch64-...-
#   make run MICROKIT_SDK=...          # boots build/ocasion.img under QEMU

ifeq ($(strip $(MICROKIT_SDK)),)
$(error MICROKIT_SDK must be specified (e.g. /opt/microkit-sdk-2.4.0))
endif

MICROKIT_BOARD  ?= qemu_virt_aarch64
MICROKIT_CONFIG ?= debug
BUILD_DIR       ?= build
CROSS           ?= aarch64-none-elf-

BOARD_DIR := $(MICROKIT_SDK)/board/$(MICROKIT_BOARD)/$(MICROKIT_CONFIG)

ARCH := ${shell grep 'CONFIG_SEL4_ARCH  ' $(BOARD_DIR)/include/kernel/gen_config.h | cut -d' ' -f4}
ifeq ($(ARCH),aarch64)
  CFLAGS_ARCH := -mstrict-align -mno-outline-atomics
else
  $(error Unsupported ARCH: $(ARCH) (port targets aarch64))
endif

CC := $(CROSS)gcc
LD := $(CROSS)ld

MICROKIT_TOOL ?= $(MICROKIT_SDK)/bin/microkit

TOP := ../..

# Cross-compiled liboqs (aarch64-none-elf, freestanding; ML-KEM-768 + ML-DSA-44).
# Default: the vendored in-tree copy (lib + headers) so the tree builds with
# no external state. Override to a separate install if you rebuild liboqs via
# scripts/build_liboqs_cross.sh (output layout: <install>/lib/liboqs.a,
# <install>/include/oqs/*.h).
OQS_INSTALL ?= $(TOP)/third_party/liboqs-aarch64-none-elf
OQS_LIB := $(OQS_INSTALL)/lib/liboqs.a

CFLAGS := $(CFLAGS_ARCH) -ffreestanding -nostdlib -fno-builtin \
          -fno-pie -fno-stack-protector -fno-stack-clash-protection \
          -g -O2 -std=gnu11 -D__NO_CTYPE -Wall -Wextra -Wno-unused-parameter -Wno-unused-function \
          -Doc_TARGET_MICROKIT -Doc_MICROKIT_SDK \
          -I$(BOARD_DIR)/include -I$(TOP)/include -I$(TOP)/src -I$(TOP) -I. \
          -Isddf/include/microkit -Isddf/include

# sDDF driver PD objects get verbose boot logging (sddf_dprintf + LOG_DRIVER)
# in the SDK debug config only: the VIRTIO_*_* feature dumps and transport
# trace lines are debug console noise, not audit trail (the [ts][pd] oc_log
# lines stay in every config - they are the product's transcript).
ifeq ($(MICROKIT_CONFIG),debug)
SDDF_DEBUG_FLAGS := -DCONFIG_DEBUG_BUILD -DDEBUG_DRIVER -DDEBUG_VIRTIO_TRANSPORT
else
SDDF_DEBUG_FLAGS :=
endif

LDFLAGS := -L$(BOARD_DIR)/lib
LIBS    := -lmicrokit -T $(BOARD_DIR)/lib/microkit.ld

# portable core, compiled once, linked into every PD
CORE_OBJS := \
        $(BUILD_DIR)/core_ring.o \
        $(BUILD_DIR)/core_ovm.o \
        $(BUILD_DIR)/core_policy.o \
        $(BUILD_DIR)/core_dp.o \
        $(BUILD_DIR)/core_sim_source.o \
        $(BUILD_DIR)/core_crash.o \
        $(BUILD_DIR)/vault_ops.o \
        $(BUILD_DIR)/sha256.o \
        $(BUILD_DIR)/chacha20.o \
        $(BUILD_DIR)/oc_crypto_stub.o \
        $(BUILD_DIR)/log_mk.o \
        $(BUILD_DIR)/fault_mk.o \
        $(BUILD_DIR)/mk_libc.o \
        $(BUILD_DIR)/rules_embed.o

# per-PD program image (each PD links separately - separate address spaces)
PD_SRCS := pd_broker_mk.c pd_vault_mk.c pd_netin_mk.c pd_dataplane_mk.c pd_appd_mk.c pd_eth_glue.c \
           pd_timer_driver_mk.c pd_timer_server_mk.c pd_rng_driver_mk.c pd_netcopy_mk.c pd_nettap_mk.c
PD_ELFS := $(addprefix $(BUILD_DIR)/, broker.elf vault.elf netin.elf dataplane.elf appd.elf eth_driver.elf \
                          timer_driver.elf timer_server.elf rng_driver.elf netcopy.elf nettap.elf \
                          uart_driver.elf serial_virt.elf)

IMAGE_FILE  := $(BUILD_DIR)/ocasion.img
REPORT_FILE := $(BUILD_DIR)/report.txt

.PHONY: all run clean
all: $(IMAGE_FILE)

$(BUILD_DIR):
	mkdir -p $@

$(BUILD_DIR)/%.o: %.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) $< -o $@

$(BUILD_DIR)/core_%.o: $(TOP)/src/core/%.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) $< -o $@

$(BUILD_DIR)/vault_ops.o: $(TOP)/src/pd/vault_ops.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) $< -o $@

$(BUILD_DIR)/sha256.o: $(TOP)/src/crypto/sha256.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) $< -o $@

$(BUILD_DIR)/chacha20.o: $(TOP)/src/crypto/chacha20.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) $< -o $@

$(BUILD_DIR)/oc_crypto_stub.o: $(TOP)/src/crypto/oc_crypto_stub.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) $< -o $@

# vault-only: real liboqs backend + the heap-enabled shim variant (64KB
# bounded pool for liboqs' one-shot allocations; all other PDs stay
# heap-free). oc_crypto_oqs.c needs the liboqs headers, nothing else does.
$(BUILD_DIR)/oc_crypto_oqs.o: $(TOP)/src/crypto/oc_crypto_oqs.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) -I$(OQS_INSTALL)/include $< -o $@

$(BUILD_DIR)/mk_libc_heap.o: mk_libc.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) -DOC_MK_HEAP_ENABLE=1 $< -o $@

# vault.elf links a DIFFERENT core set: no oc_crypto_stub.o (all occ_* come
# from the liboqs backend), no plain mk_libc.o (mk_libc_heap.o replaces it),
# plus the entropy plane: oc_ent_random -> pool -> DRBG (mk_entropy.c).
VAULT_CORE_OBJS := $(filter-out $(BUILD_DIR)/oc_crypto_stub.o $(BUILD_DIR)/mk_libc.o,$(CORE_OBJS)) \
                   $(BUILD_DIR)/oc_crypto_oqs.o \
                   $(BUILD_DIR)/mk_libc_heap.o \
                   $(BUILD_DIR)/mk_entropy.o

$(BUILD_DIR)/broker.elf: $(BUILD_DIR)/pd_broker_mk.o $(CORE_OBJS) \
                           $(BUILD_DIR)/mk_serial_broker.o
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

$(BUILD_DIR)/vault.elf: $(BUILD_DIR)/pd_vault_mk.o $(VAULT_CORE_OBJS) $(OQS_LIB) \
                          $(BUILD_DIR)/mk_serial_vault.o
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

$(BUILD_DIR)/netin.elf: $(BUILD_DIR)/pd_netin_mk.o $(CORE_OBJS) \
                           $(BUILD_DIR)/mk_serial_netin.o
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

# eth_driver PD: vendored upstream sDDF virtio-net driver (sddf/VENDOR.md)
# + Ocasion glue (hand-filled sDDF config objects, printf/assert shims).
$(BUILD_DIR)/sddf_ethernet.o: sddf/drivers/network/virtio/common/ethernet.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) $(SDDF_DEBUG_FLAGS) -DOC_ETH_SERIAL_CH=3 -Isddf/drivers/network/virtio/common $< -o $@

$(BUILD_DIR)/sddf_transport.o: sddf/virtio/transport/mmio.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) $(SDDF_DEBUG_FLAGS) $< -o $@

$(BUILD_DIR)/pd_eth_glue.o: pd_eth_glue.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) $(SDDF_DEBUG_FLAGS) $< -o $@

$(BUILD_DIR)/sddf_printf.o: sddf/util_printf.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) $(SDDF_DEBUG_FLAGS) $< -o $@

$(BUILD_DIR)/eth_driver.elf: $(BUILD_DIR)/pd_eth_glue.o $(BUILD_DIR)/sddf_ethernet.o \
                             $(BUILD_DIR)/sddf_transport.o $(BUILD_DIR)/sddf_printf.o $(CORE_OBJS) \
                             $(BUILD_DIR)/mk_serial_eth.o
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

$(BUILD_DIR)/dataplane.elf: $(BUILD_DIR)/pd_dataplane_mk.o $(CORE_OBJS) \
                               $(BUILD_DIR)/mk_serial_dataplane.o
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

# timer plane PDs need only the freestanding runtime (log/fault/libc) - no
# policy engine, no crypto, no sDDF net code. The driver holds the generic
# timer + PPI 30; the server schedules the broker's 100ms tick.
TIMER_CORE_OBJS := $(BUILD_DIR)/log_mk.o $(BUILD_DIR)/fault_mk.o $(BUILD_DIR)/mk_libc.o

$(BUILD_DIR)/timer_driver.elf: $(BUILD_DIR)/pd_timer_driver_mk.o $(TIMER_CORE_OBJS) \
                                 $(BUILD_DIR)/mk_serial_timerdrv.o
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

$(BUILD_DIR)/timer_server.elf: $(BUILD_DIR)/pd_timer_server_mk.o $(TIMER_CORE_OBJS) \
                                 $(BUILD_DIR)/mk_serial_timersrv.o
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

# rng_driver PD needs only the freestanding runtime (log/fault/libc) - like
# the timer plane. It owns the virtio-rng device and writes the entropy pool.
$(BUILD_DIR)/rng_driver.elf: $(BUILD_DIR)/pd_rng_driver_mk.o $(TIMER_CORE_OBJS) \
                               $(BUILD_DIR)/mk_serial_rng.o
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

# net plane infra PDs (copy component + mirror client): pure software, no
# device, no IRQ, no policy ring - only the freestanding runtime + the sDDF
# net queue ABI. netcopy is the driver's single client and fans frames out
# to netin (policy path) and nettap (rx-only mirror).
NET_CORE_OBJS := $(BUILD_DIR)/log_mk.o $(BUILD_DIR)/fault_mk.o $(BUILD_DIR)/mk_libc.o

$(BUILD_DIR)/netcopy.elf: $(BUILD_DIR)/pd_netcopy_mk.o $(NET_CORE_OBJS) \
                             $(BUILD_DIR)/mk_serial_copy.o
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

$(BUILD_DIR)/nettap.elf: $(BUILD_DIR)/pd_nettap_mk.o $(NET_CORE_OBJS) \
                            $(BUILD_DIR)/mk_serial_tap.o
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

# vault-only entropy glue: pool consumer + SHA-256/ChaCha20 DRBG that backs
# OQS_randombytes_custom_algorithm (mk_entropy.h is the shared contract).

$(BUILD_DIR)/appd.elf: $(BUILD_DIR)/pd_appd_mk.o $(CORE_OBJS) \
                          $(BUILD_DIR)/mk_serial_appd.o
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

$(BUILD_DIR)/mk_entropy.o: mk_entropy.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) $< -o $@

# serial plane: every policy-plane PD is an sDDF serial CLIENT (its audit
# trail reaches the PL011 through serial_virt -> uart_driver in EVERY SDK
# config - the release/benchmark console-silence finding is closed). The two
# infra PDs (uart_driver, serial_virt) get the pass-through backend instead:
# their own diagnostics stay kernel-debug-console (debug config only).
SERIAL_INFRA_OBJS := $(BUILD_DIR)/log_mk.o $(BUILD_DIR)/fault_mk.o $(BUILD_DIR)/mk_libc.o

$(BUILD_DIR)/mk_serial_infra.o: mk_serial.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) $< -o $@

$(BUILD_DIR)/mk_serial_appd.o: mk_serial.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) -Doc_SERIAL_CLIENT -DOC_LOG_SRC_PD=5 -DOC_SERIAL_TX_CH=1 $< -o $@

$(BUILD_DIR)/mk_serial_vault.o: mk_serial.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) -Doc_SERIAL_CLIENT -DOC_LOG_SRC_PD=2 -DOC_SERIAL_TX_CH=2 $< -o $@

$(BUILD_DIR)/mk_serial_netin.o: mk_serial.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) -Doc_SERIAL_CLIENT -DOC_LOG_SRC_PD=3 -DOC_SERIAL_TX_CH=3 $< -o $@

$(BUILD_DIR)/mk_serial_dataplane.o: mk_serial.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) -Doc_SERIAL_CLIENT -DOC_LOG_SRC_PD=4 -DOC_SERIAL_TX_CH=1 $< -o $@

$(BUILD_DIR)/mk_serial_broker.o: mk_serial.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) -Doc_SERIAL_CLIENT -DOC_SERIAL_TX_CH=6 $< -o $@

$(BUILD_DIR)/mk_serial_eth.o: mk_serial.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) -Doc_SERIAL_CLIENT -DOC_SERIAL_TX_CH=3 $< -o $@

$(BUILD_DIR)/mk_serial_timerdrv.o: mk_serial.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) -Doc_SERIAL_CLIENT -DOC_SERIAL_TX_CH=2 $< -o $@

$(BUILD_DIR)/mk_serial_timersrv.o: mk_serial.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) -Doc_SERIAL_CLIENT -DOC_SERIAL_TX_CH=2 $< -o $@

$(BUILD_DIR)/mk_serial_rng.o: mk_serial.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) -Doc_SERIAL_CLIENT -DOC_SERIAL_TX_CH=2 $< -o $@

$(BUILD_DIR)/mk_serial_copy.o: mk_serial.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) -Doc_SERIAL_CLIENT -DOC_SERIAL_TX_CH=5 $< -o $@

$(BUILD_DIR)/mk_serial_tap.o: mk_serial.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) -Doc_SERIAL_CLIENT -DOC_SERIAL_TX_CH=1 $< -o $@

$(BUILD_DIR)/sddf_uart.o: sddf/drivers/serial/uart/uart.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) -Isddf/drivers/serial/uart $< -o $@

$(BUILD_DIR)/pd_uart_glue.o: pd_uart_glue.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) $< -o $@

$(BUILD_DIR)/sddf_serial_virt.o: sddf/components/serial/virt_tx.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) -Isddf/components/serial $< -o $@

$(BUILD_DIR)/pd_serial_virt_glue.o: pd_serial_virt_glue.c | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) $< -o $@

# uart_driver PD: vendored upstream sDDF PL011 driver + glue (hand-filled
# sDDF config objects). Its own diagnostics ride the kernel debug console
# (mk_serial_infra.o) - the AUDIT trail does not pass through this PD.
$(BUILD_DIR)/uart_driver.elf: $(BUILD_DIR)/pd_uart_glue.o $(BUILD_DIR)/sddf_uart.o \
                                $(BUILD_DIR)/sddf_printf.o $(BUILD_DIR)/mk_serial_infra.o $(SERIAL_INFRA_OBJS)
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

# serial_virt PD: vendored upstream sDDF serial tx virtualiser + glue.
$(BUILD_DIR)/serial_virt.elf: $(BUILD_DIR)/pd_serial_virt_glue.o $(BUILD_DIR)/sddf_serial_virt.o \
                                $(BUILD_DIR)/sddf_printf.o $(BUILD_DIR)/mk_serial_infra.o $(SERIAL_INFRA_OBJS)
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

$(IMAGE_FILE) $(REPORT_FILE): ocasion.system $(PD_ELFS)
	$(MICROKIT_TOOL) ocasion.system \
	--search-path $(BUILD_DIR) \
	--viper-output $(BUILD_DIR)/viper \
	--board $(MICROKIT_BOARD) --config $(MICROKIT_CONFIG) \
	-o $(IMAGE_FILE) -r $(REPORT_FILE)

run: $(IMAGE_FILE)
	./run_qemu.sh $(IMAGE_FILE)

clean:
	rm -rf $(BUILD_DIR)
