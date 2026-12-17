# confined_d

Dependencies (Ubuntu): `sudo apt install gcc make libseccomp-dev apparmor-utils netcat-openbsd strace`
(`netcat-openbsd` is needed because `tests/test.sh` uses `nc -q1`.)

```sh
make
sudo make test   # creates the confd user if missing, loads the AppArmor profile, runs our tests and the harness
```
