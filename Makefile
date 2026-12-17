.RECIPEPREFIX = >
CC      = gcc
CFLAGS  = -Wall -Wextra -Werror -g -O2 -I. -Itests
LDLIBS  = -lseccomp
PROFILE = usr.local.bin.confined_d
SRCS    = confined_d.c confine.c probes.c tests/extra_probes.c

all: confined_d run_tests

confined_d: $(SRCS) common.h confine.h probes.h tests/extra_probes.h
> $(CC) $(CFLAGS) -o $@ $(SRCS) $(LDLIBS)

run_tests: harness/run_tests.c probes.c probes.h
> $(CC) -Wall -Wextra -g -I. -o $@ harness/run_tests.c probes.c

load-profile:
> cp policy/$(PROFILE) /etc/apparmor.d/$(PROFILE)
> apparmor_parser -r /etc/apparmor.d/$(PROFILE)

ensure-user:
> @id confd >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin confd

test: all ensure-user load-profile
> @bash tests/test.sh; a=$$?; ./run_tests; b=$$?; [ $$a -eq 0 ] && [ $$b -eq 0 ]

clean:
> rm -f confined_d run_tests

.PHONY: all ensure-user load-profile test clean
