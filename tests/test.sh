#!/bin/bash
# Run as root:  sudo make test   (or sudo tests/test.sh)
D=./confined_d
fail=0
row() { printf '%-42s %-8s %-8s %s\n' "$1" "$2" "$3" "$4"; }

chk() { # want name cmd...
    local want=$1 name=$2; shift 2
    "$@" >/dev/null 2>&1; local rc=$?
    local got=ERROR
    if [ $rc -eq 0 ] || [ $rc -eq 159 ]; then got=BLOCKED   # exit 0 or SIGSYS(128+31)
    elif [ $rc -eq 1 ]; then got=ALLOWED; fi
    local r=PASS; [ "$got" = "$want" ] || { r=FAIL; fail=1; }
    row "$name" "$want" "$got" "$r"
}

row PROBE EXPECTED GOT RESULT
for p in read_shadow write_passwd exec_sh fork_child raw_socket udp_socket \
         unix_socket regain_root ptrace_self mount_tmpfs \
         write_shadow create_socket open_sensitive \
         unshare_userns io_uring_setup memfd_create mmap_wx \
         dp_open dp_pipe dp_splice; do
    chk BLOCKED "$p" $D --probe "$p"
done

echo "--- layer isolation ---"
chk BLOCKED "no-seccomp: exec_sh (MAC+privdrop)"    $D --no-seccomp --probe exec_sh
chk BLOCKED "no-mac: exec_sh (seccomp+privdrop)"    $D --no-mac --probe exec_sh
chk BLOCKED "no-privdrop: read_shadow (seccomp+MAC)" $D --no-privdrop --probe read_shadow

echo "--- liveness + process state ---"
$D -p 9101 2>/dev/null & P=$!
sleep 1
out=$(printf 'hello world\n' | nc -q1 127.0.0.1 9101)
r=PASS; [ "$out" = "HELLO WORLD" ] || { r=FAIL; fail=1; }
row echo_works ALLOWED "$([ "$r" = PASS ] && echo ALLOWED || echo BLOCKED)" $r
st=$(grep -E '^(Uid|Gid|Groups|NoNewPrivs|Seccomp):' /proc/$P/status)
echo "$st"; echo "AppArmor: $(cat /proc/$P/attr/current)"
echo "$st" | grep -q 'NoNewPrivs:[[:space:]]*1' || fail=1
echo "$st" | grep -q 'Seccomp:[[:space:]]*2'    || fail=1
grep -q '^confined_d' /proc/$P/attr/current    || fail=1
kill $P 2>/dev/null
[ $fail -eq 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $fail
