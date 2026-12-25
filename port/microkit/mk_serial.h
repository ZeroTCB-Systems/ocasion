/*
 * mk_serial.h - sDDF serial-plane client backend (Ocasion Microkit build).
 *
 * The audit transcript used to ride microkit_dbg_puts -> seL4_DebugPutString,
 * a kernel DEBUG-build syscall: release/benchmark images were console-silent
 * (CONFIG_AUDIT.txt finding). The serial plane replaces that sink: every
 * policy-plane PD is an sDDF serial CLIENT - oc_log()/oc_dbg_puts() bytes go
 * into the PD's tx queue ring and reach the PL011 through serial_virt ->
 * uart_driver, in every SDK config.
 *
 * Compiled per client PD with -DOC_SERIAL_CLIENT -DOC_SERIAL_TX_CH=<ch>.
 * In the two infrastructure PDs that are NOT clients (uart_driver,
 * serial_virt) it compiles to a pass-through to microkit_dbg_puts: their own
 * infra lines stay debug-console-only, the audit transcript does not depend
 * on them.
 */
#ifndef OC_MK_SERIAL_H
#define OC_MK_SERIAL_H

/* defined in log_mk.c (also routed through the serial plane when built as
 * a client; pass-through to the kernel debug console otherwise) */
void oc_dbg_puts(const char *s);

/* both idempotent; the first call lazy-initialises the tx queue handle */
void oc_serial_init(void);
void oc_serial_puts(const char *s);

/* the sink oc_log()/oc_dbg_puts() (log_mk.c) write through. Compiled per PD:
 *   - broker + sDDF infrastructure PDs: straight oc_serial_puts() (the
 *     kernel-debug-console passthrough is release-dead, but top-level PDs
 *     reach the serial plane via their own notify - proven in every config);
 *   - the four broker-CHILD PDs (appd, vault, netin, dataplane): ship the
 *     line to the broker over the EXISTING policy-plane ring (OC_OP_LOG)
 *     - child->new-channel notify was found to be silently dropped in
 *     release/benchmark kernels (PORT_NOTES §12), while child->broker ring
 *     traffic is proven; the broker relays into its own serial client. */
void oc_log_emit(const char *s);

#endif /* OC_MK_SERIAL_H */
