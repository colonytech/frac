/*
 * hello_linux_elf.c — Unmodified Standard Linux C POSIX Test Binary
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/utsname.h>

int main(int argc, char **argv) {
    (void)argv;
    struct utsname u;
    memset(&u, 0, sizeof(u));
    uname(&u);

    struct timespec ts0, ts1;
    clock_gettime(CLOCK_MONOTONIC, &ts0);

    size_t n = 4096;
    uint32_t *buf = (uint32_t *)malloc(n * sizeof(uint32_t));
    if (!buf) return 1;
    uint32_t acc = 0x811c9dc5u;
    for (size_t i = 0; i < n; ++i) {
        buf[i] = (uint32_t)(i * 2654435761u + 17u);
        acc ^= buf[i];
        acc *= 0x01000193u;
    }
    free(buf);

    clock_gettime(CLOCK_MONOTONIC, &ts1);
    printf("HELLO_LINUX_ELF_OK sys=%s rel=%s arch=%s argc=%d fnv32=0x%08x dt_ns=%d\n",
           u.sysname, u.release, u.machine, argc, acc,
           (int)(ts1.tv_nsec - ts0.tv_nsec));
    return 0;
}
