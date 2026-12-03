#define _GNU_SOURCE
#include <dlfcn.h>
#include <linux/stat.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
typedef int (*statx_fn)(int, const char *, int, unsigned int, struct statx *);
int statx(int dirfd, const char *path, int flags, unsigned int mask, struct statx *buf) {
    static statx_fn real_statx;
    if (!real_statx) real_statx = (statx_fn)dlsym(RTLD_NEXT, "statx");
    if (!real_statx) return -1;
    int result = real_statx(dirfd, path, flags, mask, buf);
    if (result == 0 && path && path[0] == 0 && (flags & 0x1000) && (mask & 0x4000u)) {
        buf->stx_mask &= ~0x4000u;
        dprintf(STDERR_FILENO, "FAULT_INJECTION statx_unique_mount_id_cleared=1\n");
    }
    return result;
}
