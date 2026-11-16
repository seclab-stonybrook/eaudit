#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/mman.h>

/* Generate valid mprotect calls with PROT_EXEC, which eAudit records. */

static void die(const char *msg) {
    perror(msg);
    exit(1);
}

int main(int argc, char **argv) {
    long long loops, i;
    long pagesz;
    void *base;

    if (argc != 2) {
        fprintf(stderr, "Usage: %s <loops>\n", argv[0]);
        return 1;
    }

    loops = atoll(argv[1]);
    if (loops <= 0) {
        fprintf(stderr, "loops must be > 0\n");
        return 1;
    }

    pagesz = sysconf(_SC_PAGESIZE);
    if (pagesz <= 0) {
        die("sysconf(_SC_PAGESIZE)");
    }

    base = mmap(NULL, pagesz,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1, 0);
    if (base == MAP_FAILED) {
        die("mmap");
    }

    for (i = 0; i < loops; i++) {
        if (mprotect(base, pagesz, PROT_READ | PROT_EXEC) != 0)
            die("mprotect READ|EXEC");

        if (mprotect(base, pagesz,
                     PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
            die("mprotect READ|WRITE|EXEC");
    }

    munmap(base, pagesz);
    return 0;
}
