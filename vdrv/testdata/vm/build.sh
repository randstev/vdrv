#!/bin/bash
# Builds everything the virtual machine needs into a directory:
#   build.sh DIR
# Uses the running kernel. Written for Debian on x86-64.
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
export PATH=$PATH:/usr/sbin:/sbin
release=$(uname -r)
kernel=/lib/modules/$release/kernel
root=$out/root
libs=lib/x86_64-linux-gnu
mkdir -p "$root/modules" "$root/bin" "$root/$libs" "$root/lib64"

cd "$src"
CGO_ENABLED=0 go build -trimpath -o "$root/init" ./guest
go build -trimpath -o "$out/host" ./host

: > "$root/modules/order"
for m in arch/x86/crypto/crc32c-intel crypto/crc32c_generic lib/crc16 lib/libcrc32c \
	fs/mbcache fs/jbd2/jbd2 fs/ext4/ext4 fs/xfs/xfs \
	lib/raid6/raid6_pq crypto/xor crypto/blake2b_generic fs/btrfs/btrfs \
	fs/fat/fat fs/fat/vfat fs/nls/nls_cp437 fs/nls/nls_ascii \
	drivers/md/dm-mod drivers/md/dm-flakey drivers/block/virtio_blk; do
	xz -dc "$kernel/$m.ko.xz" > "$root/modules/${m##*/}.ko"
	echo "${m##*/}.ko" >> "$root/modules/order"
done

dmsetup=$(command -v dmsetup)
cp "$dmsetup" "$root/bin/"
for l in $(ldd "$dmsetup" | grep -o '/lib/x86[^ ]*'); do
	cp -L "$l" "$root/$libs/"
done
cp -L /lib64/ld-linux-x86-64.so.2 "$root/lib64/"

cp "/boot/vmlinuz-$release" "$out/vmlinuz"
(cd "$root" && find . | cpio -o -H newc --quiet | zstd -q -3 -f -o "$out/initrd")
