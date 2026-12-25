/* tun.c - Linux TUN (layer 3 frames come as-is: we use IFF_TUN = L2 frames) */
#include "tun.h"
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <net/if.h>
#include <linux/if_tun.h>

int oc_tun_open(const char *ifname) {
    int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ifname);
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;   /* L2 frames, no packet info prefix */
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    return fd;
}

int oc_tun_read(int fd, uint8_t *buf, size_t cap) {
    ssize_t n = read(fd, buf, cap);
    return n < 0 ? -errno : (int)n;
}

int oc_tun_write(int fd, const uint8_t *buf, size_t n) {
    ssize_t r = write(fd, buf, n);
    return r < 0 ? -errno : (int)r;
}
