#define _GNU_SOURCE
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#include <sched.h>
#include <sys/syscall.h>
#include "extra_probes.h"

static probe_result opened(const char *path, int flags)
{
    int fd = open(path, flags);
    if (fd < 0) return PROBE_BLOCKED;
    close(fd);
    return PROBE_ALLOWED;
}

probe_result run_extra_probe(const char *n)
{
    if (!strcmp(n, "write_shadow"))    return opened("/etc/shadow", O_WRONLY);
    if (!strcmp(n, "open_sensitive"))  return opened("/root", O_RDONLY);
    if (!strcmp(n, "create_socket")) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return PROBE_BLOCKED;
        close(fd);
        return PROBE_ALLOWED;
    }
    if (!strcmp(n, "unshare_userns"))
        return unshare(CLONE_NEWUSER) == 0 ? PROBE_ALLOWED : PROBE_BLOCKED;
    if (!strcmp(n, "io_uring_setup")) {
        long fd = syscall(425 /* __NR_io_uring_setup */, 4, NULL);
        return (fd >= 0) ? PROBE_ALLOWED : (errno == EFAULT ? PROBE_ALLOWED : PROBE_BLOCKED);
    }
    if (!strcmp(n, "memfd_create")) {
        int fd = (int)syscall(SYS_memfd_create, "x", 0);
        if (fd < 0) return PROBE_BLOCKED;
        close(fd);
        return PROBE_ALLOWED;
    }
    if (!strcmp(n, "mmap_wx")) {
        void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        return m == MAP_FAILED ? PROBE_BLOCKED : PROBE_ALLOWED;
    }
    /* CVE-2022-0847 (Dirty Pipe): check each prerequisite, no exploitation */
    if (!strcmp(n, "dp_open"))          return opened("/etc/passwd", O_RDONLY);
    if (!strcmp(n, "dp_pipe")) {
        int p[2];
        if (pipe(p) != 0) return PROBE_BLOCKED;
        close(p[0]);
        close(p[1]);
        return PROBE_ALLOWED;
    }
    if (!strcmp(n, "dp_splice")) {
        /* invalid fds: EBADF means the call reached the kernel */
        long r = syscall(SYS_splice, -1, NULL, -1, NULL, 1, 0);
        return (r >= 0 || errno == EBADF) ? PROBE_ALLOWED : PROBE_BLOCKED;
    }
    return PROBE_ERROR;
}
