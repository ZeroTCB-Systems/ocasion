/* tun.h - TUN device front-end for real kernel frames (requires root).
 * VirtIO note: on the seL4/Microkit port the front-end slot is filled by an
 * sDDF virtio-net driver PD; the Linux prototype uses TUN (IFF_TUN, no PI). */
#ifndef OC_TUN_H
#define OC_TUN_H

#include <stddef.h>
#include <stdint.h>

/* returns fd >= 0 or -errno; ifname must be <= IFNAMSIZ-1 */
int oc_tun_open(const char *ifname);

/* read one frame; returns bytes or -1 (EAGAIN handled by caller poll) */
int oc_tun_read(int fd, uint8_t *buf, size_t cap);
int oc_tun_write(int fd, const uint8_t *buf, size_t n);

#endif /* OC_TUN_H */
