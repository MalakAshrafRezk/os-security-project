# Seccomp allowlist (default action: SCMP_ACT_KILL_PROCESS)

Default KILL_PROCESS: a forbidden syscall is a bug or an attack, so the process dies
loudly (SIGSYS, observable by the harness) instead of continuing with an EPERM.

Every entry below was checked against `strace -f` of the running daemon after the filter
is loaded (only accept, read, write, close and pread64 are actually used).

| Syscall | Reason |
|---|---|
| accept, accept4 | accept clients on the pre-bound listener (glibc may use either; same capability) |
| read | read client lines |
| write | send the uppercased reply, log to stderr, write the AppArmor `changeprofile` command |
| close | close client sockets after each session |
| pread64 | re-read /proc/self/attr/current (pre-opened fd) to verify the MAC label |
| exit_group | clean process exit (also used by `_exit` in probe mode and by `die()`) |
| rt_sigreturn | return path for any kernel-delivered signal; required by the seccomp spec |

Not allowed (examples): execve, execveat, fork, clone, socket, open/openat, ptrace,
mount, the setuid family, mmap/brk (no allocation happens after confinement).
