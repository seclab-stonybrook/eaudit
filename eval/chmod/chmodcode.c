#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>

/* Generate valid chmod calls on a private file. */

static void die(const char *msg) {
    perror(msg);
    exit(1);
}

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

    /* Keep the audited chmod pathname minimal. Each worker has a private
     * directory, so the hot loop can use the one-byte relative path "f"
     * without sharing a file with other workers. */
    char dirname[] = "dXXXXXX";
    if (!mkdtemp(dirname)) {
        die("mkdtemp");
    }
    if (chdir(dirname) < 0) die("chdir worker directory");

    const char *file_path = "f";
    int fd = open(file_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd < 0) die("open file");
    if (write(fd, "x", 1) < 0) die("write file");
    close(fd);

    for (i = 0; i < loops; i++) {
        if (chmod(file_path, 0600) < 0) die("chmod");
    }

    unlink(file_path);
    if (chdir("..") < 0) die("chdir parent directory");
    rmdir(dirname);

    return 0;
}
