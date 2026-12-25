/* transport_linux.c - shm_open/mmap channel transport */
#include "transport.h"
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

static void shm_path(char *dst, size_t n, const char *run, const char *name) {
    snprintf(dst, n, "/oc_%s_%s", run, name);
}

static int shm_open_map(const char *run, const char *name, oc_channel **out, int create) {
    char path[128];
    shm_path(path, sizeof path, run, name);
    int fd = shm_open(path, create ? (O_CREAT | O_EXCL | O_RDWR) : O_RDWR, 0600);
    if (fd < 0) return -errno;
    if (create && ftruncate(fd, (off_t)sizeof(oc_channel))) { close(fd); return -errno; }
    oc_channel *ch = mmap(NULL, sizeof(oc_channel), PROT_READ | PROT_WRITE,
                          MAP_SHARED, fd, 0);
    close(fd);
    if (ch == MAP_FAILED) return -errno;
    if (create) oc_ring_init(ch);
    else {
        /* sanity: geometry must match this binary's layout */
        if (ch->ring.slots != OC_RING_SLOTS) { munmap(ch, sizeof(oc_channel)); return -EINVAL; }
    }
    *out = ch;
    return 0;
}

int oc_shm_create(const char *run, const char *name, oc_channel **out) {
    return shm_open_map(run, name, out, 1);
}
int oc_shm_attach(const char *run, const char *name, oc_channel **out) {
    return shm_open_map(run, name, out, 0);
}

void oc_shm_close(const char *run, const char *name, int destroy) {
    char path[128];
    shm_path(path, sizeof path, run, name);
    shm_unlink(path);
}
