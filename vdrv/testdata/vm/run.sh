#!/bin/bash
# Runs the tests in virtual machines, several at a time:
#   run.sh [quick|full]
# JOBS sets how many machines run at once, SEED the first seed.
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
export PATH=$PATH:/usr/sbin:/sbin
mode=${1:-quick}
jobs=${JOBS:-4}
seed=${SEED:-1}
case $mode in
quick) seeds=1 secs=3 points=16 gens=2 ;;
full) seeds=3 secs=6 points=32 gens=3 ;;
*) echo "usage: run.sh [quick|full]" >&2; exit 2 ;;
esac

for c in go qemu-system-x86_64 mkfs.ext4 mkfs.xfs mkfs.btrfs mkfs.vfat dmsetup cpio xz zstd; do
	command -v "$c" > /dev/null || { echo "missing: $c" >&2; exit 2; }
done
[ -w /dev/kvm ] || { echo "no access to /dev/kvm" >&2; exit 2; }

VMDIR=$(mktemp -d)
export VMDIR
trap 'rm -rf -- "$VMDIR"' EXIT
"$src/build.sh" "$VMDIR"

{
	for ((s = seed; s < seed + seeds; s++)); do
		for fs in ext4 ext4:data=writeback ext4:data=journal xfs btrfs vfat; do
			echo "crash $fs $s $secs $points $gens"
		done
		for fs in ext4 ext4:data=writeback xfs; do
			echo "flaky $fs $s $((secs * 5)) 0 0"
		done
	done
	for fs in ext4 xfs btrfs; do
		echo "full $fs $seed $((secs * 5)) 0 0"
	done
} | xargs -P "$jobs" -L 1 bash -c '
	mode=$0
	[ "$mode" = crash ] && mode=
	MODE=$mode exec "$VMDIR/host" "$@"' && echo "all passed" || { echo "FAILED" >&2; exit 1; }
