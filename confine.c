#define _GNU_SOURCE
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <seccomp.h>
#include "common.h"
#include "confine.h"

static int mac_fd = -1; /* opened before seccomp: open() is not allowed afterwards */

static void drop_privileges(const char *user)
{
    struct passwd *pw = getpwnam(user);
    if (!pw) die_msg("unknown user");
    uid_t uid = pw->pw_uid;
    gid_t gid = pw->pw_gid;

    if (setgroups(0, NULL) != 0) die("setgroups");
    if (setgid(gid) != 0) die("setgid");
    if (setuid(uid) != 0) die("setuid");

    if (setuid(0) == 0 || setgid(0) == 0)
        die_msg("privilege drop is reversible");

    uid_t r, e, s;
    gid_t rg, eg, sg;
    if (getresuid(&r, &e, &s) != 0) die("getresuid");
    if (getresgid(&rg, &eg, &sg) != 0) die("getresgid");
    if (r != uid || e != uid || s != uid || rg != gid || eg != gid || sg != gid)
        die_msg("real/effective/saved IDs not fully dropped");
}

static void set_no_new_privs(void)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) die("PR_SET_NO_NEW_PRIVS");
}

static void install_seccomp(void)
{
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);
    if (!ctx) die("seccomp_init");

    const int allow[] = {
        SCMP_SYS(accept), SCMP_SYS(accept4), SCMP_SYS(read), SCMP_SYS(write),
        SCMP_SYS(close), SCMP_SYS(pread64),
        SCMP_SYS(exit_group), SCMP_SYS(rt_sigreturn),
    };
    for (size_t i = 0; i < sizeof allow / sizeof allow[0]; i++)
        if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, allow[i], 0) != 0)
            die("seccomp_rule_add");

    if (seccomp_load(ctx) != 0) die("seccomp_load");
    seccomp_release(ctx);
}

static void enter_mac(void)
{
    static const char cmd[] = "changeprofile confined_d";
    if (write(mac_fd, cmd, sizeof cmd - 1) != (ssize_t)(sizeof cmd - 1))
        die("aa changeprofile");

    char b[256];
    ssize_t n = pread(mac_fd, b, sizeof b - 1, 0);
    if (n <= 0) die("read attr/current");
    b[n] = 0;
    if (strncmp(b, "confined_d", 10) != 0) die_msg("MAC: process is not confined");
    close(mac_fd);
}

void confine(const struct confine_opts *o)
{
    if (!o->no_mac) {
        mac_fd = open("/proc/self/attr/current", O_RDWR);
        if (mac_fd < 0) die("open attr/current");
    }
    if (!o->no_privdrop) drop_privileges(o->user);
    set_no_new_privs();
    if (!o->no_seccomp) install_seccomp();
    if (!o->no_mac) enter_mac();
}
