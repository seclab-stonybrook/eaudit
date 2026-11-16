#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/syscall.h>

/*
 * renamecode: fast-fail rename storm.
 *
 * Usage: renamecode <loops>
 *
 *   - For each loop:
 *       renameat2(-1, "x", -1, "y", 0)  -> -EBADF
 *   - Very cheap error path; eAudit logs it, --filter-invalid drops it.
 */

int main(int argc, char **argv) {
    long long loops, i;

    if (argc != 2) {
        fprintf(stderr, "Usage: %s <loops>\n", argv[0]);
        return 1;
    }

    loops = atoll(argv[1]);
    if (loops <= 0) {
        fprintf(stderr, "loops must be > 0\n");
        return 1;
    }

    static const char *oldname = "x";
    static const char *newname = "y";

    for (i = 0; i < loops; i++) {
        long ret = syscall(SYS_renameat2,
                           -1, oldname,   /* invalid dirfd -> EBADF */
                           -1, newname,
                           0);
        (void)ret;  /* your logger sees ret on sys_exit_renameat2 */
    }

    return 0;
}
