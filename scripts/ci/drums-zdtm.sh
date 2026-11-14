#!/bin/bash
# The zdtm tests the Drums patches add (nested pid/user/net/mount namespaces, --userns-remap, memory protection
# keys, restarted syscalls, RLIMIT_FSIZE), plus a few upstream basics, run as root on a GitHub-hosted runner.
# The preparation mirrors scripts/ci/run-ci-tests.sh. Run from the repository root after `make` and `make -C test/zdtm`.
set -x -e

# Ubuntu >= 24.04 blocks user namespaces for unprivileged users through AppArmor; the tests need them.
sysctl kernel.apparmor_restrict_unprivileged_userns=0 || :
modprobe -v sit || :
modprobe -v ipip || :
# a user with id 1000 (the one the userns tests map)
adduser -u 1000 --disabled-password --gecos "criutest" criutest || :

ulimit -c unlimited
cgid=$$
cleanup_cgroup() {
	./test/zdtm_umount_cgroups "$cgid"
}
trap cleanup_cgroup EXIT
./test/zdtm_mount_cgroups "$cgid"
echo "|$(pwd)/test/abrt.sh %P %p %s %e" > /proc/sys/kernel/core_pattern

chmod 0777 test/ test/zdtm/static test/zdtm/transition
./criu/criu check
./criu/criu check --all || echo $?

TESTS=(
	zdtm/static/env00
	zdtm/static/maps00
	zdtm/static/rlimits02
	zdtm/static/restartblock01
	zdtm/static/pkey01
	zdtm/static/pidns_nested02
	zdtm/static/pidns_nested03
	zdtm/static/pidns_nested04
	zdtm/static/pidns_unshare01
	zdtm/static/pidns_unshare02
	zdtm/static/userns_nested01
	zdtm/static/userns_nested02
	zdtm/static/userns_netns01
	zdtm/static/userns_zombie01
	zdtm/static/userns_seccomp01
	zdtm/static/userns_sk01
	zdtm/static/userns_utsipc01
	zdtm/static/userns_mntns01
	zdtm/static/userns_container01
	zdtm/static/userns_chrome01
	zdtm/static/userns_remap01
)
ARGS=()
for t in "${TESTS[@]}"; do
	ARGS+=(-t "$t")
done
./test/zdtm.py run "${ARGS[@]}" --keep-going -k always
