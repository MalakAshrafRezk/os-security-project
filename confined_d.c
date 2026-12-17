#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <getopt.h>
#include <signal.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include "common.h"
#include "confine.h"
#include "probes.h"
#include "tests/extra_probes.h"

static int make_listener(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) die("socket");
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) < 0) die("setsockopt");

    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    if (inet_pton(AF_INET, "127.0.0.1", &a.sin_addr) != 1) die_msg("inet_pton");
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) die("bind");
    if (listen(fd, 8) < 0) die("listen");
    return fd;
}

static int write_all(int fd, const char *p, size_t n)
{
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static void handle(int cfd)
{
    char buf[1025];
    size_t len = 0;
    for (;;) {
        ssize_t n = read(cfd, buf + len, sizeof buf - len);
        if (n <= 0) return;                      /* EOF or error */
        len += (size_t)n;
        char *nl;
        while ((nl = memchr(buf, '\n', len))) {
            size_t ll = (size_t)(nl - buf) + 1;
            for (size_t i = 0; i < ll; i++) buf[i] = (char)toupper((unsigned char)buf[i]);
            if (write_all(cfd, buf, ll) < 0) return;
            memmove(buf, buf + ll, len - ll);
            len -= ll;
        }
        if (len >= sizeof buf) {                 /* >1024 bytes without newline */
            fprintf(stderr, "line too long, closing client\n");
            return;
        }
    }
}

static void serve(int lfd)
{
    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            die("accept");
        }
        handle(cfd);
        close(cfd);
    }
}

int main(int argc, char **argv)
{
    int port = 9000;
    const char *probe = NULL;
    struct confine_opts o = { .user = "confd" };

    enum { OPT_PROBE = 256, OPT_NOSEC, OPT_NOMAC, OPT_NOPD };
    static const struct option longopts[] = {
        { "probe",        required_argument, 0, OPT_PROBE },
        { "no-seccomp",   no_argument,       0, OPT_NOSEC },
        { "no-mac",       no_argument,       0, OPT_NOMAC },
        { "no-privdrop",  no_argument,       0, OPT_NOPD  },
        { 0, 0, 0, 0 }
    };

    int c;
    while ((c = getopt_long(argc, argv, "p:", longopts, NULL)) != -1) {
        switch (c) {
        case 'p':       port = atoi(optarg);  break;
        case OPT_PROBE: probe = optarg;       break;
        case OPT_NOSEC: o.no_seccomp = true;  break;
        case OPT_NOMAC: o.no_mac = true;      break;
        case OPT_NOPD:  o.no_privdrop = true; break;
        default: return 2;
        }
    }

    int lfd = make_listener(port);   /* bind before dropping privileges */
    signal(SIGPIPE, SIG_IGN);        /* a client hanging up must not kill us */
    confine(&o);

    if (probe) {
        probe_result r = run_probe(probe);
        if (r == PROBE_ERROR) r = run_extra_probe(probe);
        fflush(stderr);
        _exit((int)r);               /* SIGSYS death is read as BLOCKED by the harness */
    }
    serve(lfd);
    return 0;
}
