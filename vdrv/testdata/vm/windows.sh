#!/bin/bash
# Runs the tests on a Windows machine in QEMU and cuts its power:
#   IMAGE=win.qcow2 VARS=OVMF_VARS.fd KEY=id_ed25519 LOGIN=user windows.sh
# See README.md. The image and the variables are not changed.
set -euo pipefail
: "${IMAGE:?qcow2 disk of the machine}" "${VARS:?its UEFI variables}"
: "${KEY:?private SSH key}" "${LOGIN:?user name}"
code=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}
port=${PORT:-2222}
cuts=${CUTS:-5}
image=$(realpath "$IMAGE")
key=$(realpath "$KEY")
src=$(cd "$(dirname "$0")/../.." && pwd)
root=$(dirname "$src")

if (exec 3<> "/dev/tcp/127.0.0.1/$port") 2> /dev/null; then
	echo "port $port is in use" >&2
	exit 2
fi
tmp=$(mktemp -d)
vm=
cleanup() {
	if [ -n "$vm" ]; then
		kill -9 "$vm" 2> /dev/null || true
		wait "$vm" 2> /dev/null || true
	fi
	rm -rf -- "$tmp"
}
trap cleanup EXIT

win() {
	timeout "${limit:-60}" ssh -n -i "$key" -p "$port" -o BatchMode=yes -o ConnectTimeout=5 -o LogLevel=ERROR \
		-o IdentitiesOnly=yes -o UserKnownHostsFile="$tmp/known" -o StrictHostKeyChecking=accept-new "$LOGIN@127.0.0.1" "$@"
}

boot() {
	qemu-system-x86_64 -name vdrv-windows -machine q35,accel=kvm \
		-cpu host,hv_relaxed,hv_spinlocks=0x1fff,hv_vapic,hv_time -smp 2,sockets=1,cores=2,threads=1 -m 4G \
		-drive "if=pflash,format=raw,readonly=on,file=$code" -drive "if=pflash,format=raw,file=$tmp/vars.fd" \
		-device ich9-ahci,id=ahci -drive "file=$tmp/disk.qcow2,format=qcow2,if=none,id=hd0,discard=unmap" \
		-device ide-hd,drive=hd0,bus=ahci.0,bootindex=1 \
		-netdev "user,id=n0,restrict=on,hostfwd=tcp:127.0.0.1:$port-:22" -device e1000e,netdev=n0 \
		-display none -rtc base=localtime &
	vm=$!
	for _ in $(seq 120); do
		kill -0 "$vm" 2> /dev/null || break
		if limit=8 win ver > /dev/null 2>&1; then return; fi
		sleep 1
	done
	echo "the machine did not start" >&2
	exit 1
}

# power NAME WRITER CUTS: returns 1 if anything was lost.
power() {
	local name=$1 writer=$2 n=$3 bad=0 cut i last out writers
	for i in 1 2 3; do
		win "set VDRV_CHILD=tx-new&& vdrvtest\\good.exe vdrvtest\\$name$i.img" > /dev/null
		echo 0 > "$tmp/ack$i"
	done
	for ((cut = 1; cut <= n; cut++)); do
		writers=()
		for i in 1 2 3; do
			limit=300 win "set VDRV_CHILD=tx&& vdrvtest\\$writer vdrvtest\\$name$i.img" > "$tmp/out$i" 2>&1 &
			writers+=($!)
		done
		sleep $((4 + RANDOM % 5)).$((RANDOM % 10))
		kill -9 "$vm"
		wait "$vm" 2> /dev/null || true
		vm=
		wait "${writers[@]}" || true
		for i in 1 2 3; do
			last=$(tr -d '\r' < "$tmp/out$i" | grep -aE '^[0-9]+$' | tail -n 1 || true)
			if [ -n "$last" ]; then echo "$last" > "$tmp/ack$i"; fi
		done
		boot
		for i in 1 2 3; do
			out=$(win "set VDRV_CHILD=tx-check&& vdrvtest\\good.exe vdrvtest\\$name$i.img $(cat "$tmp/ack$i")" 2>&1 | tr -d '\r' | grep -av '^started$' || true)
			echo "$name, power cut $cut, image $i, promised $(cat "$tmp/ack$i"): ${out:-no answer}"
			case $out in OK:*) ;; *) bad=1 ;; esac
		done
	done
	return $bad
}

# The test suite needs its sources and documents too.
mkdir -p "$tmp/pack/vdrvtest" "$tmp/broken"
cp -r "$src" "$root/docs" "$root/go.mod" "$root/go.sum" "$tmp/pack/vdrvtest/"
rm -rf "$tmp/pack/vdrvtest/vdrv/testdata/vm"
cp -r "$tmp/pack/vdrvtest/." "$tmp/broken/"
sed -i 's/{ return s\.f\.Sync() }/{ return nil }/' "$tmp/broken/vdrv/storage.go"
if cmp -s "$src/storage.go" "$tmp/broken/vdrv/storage.go"; then
	echo "cannot remove Sync from storage.go" >&2
	exit 1
fi
(cd "$root" && GOOS=windows go test -trimpath -c -o "$tmp/pack/vdrvtest/good.exe" ./vdrv)
(cd "$tmp/broken" && GOOS=windows go test -trimpath -c -o "$tmp/pack/vdrvtest/bad.exe" ./vdrv)

qemu-img create -q -f qcow2 -b "$image" -F qcow2 "$tmp/disk.qcow2"
cp "$VARS" "$tmp/vars.fd"
chmod u+w "$tmp/vars.fd"
boot
tar -C "$tmp/pack" -cf "$tmp/pack.tar" vdrvtest
scp -q -i "$key" -P "$port" -o BatchMode=yes -o IdentitiesOnly=yes -o UserKnownHostsFile="$tmp/known" "$tmp/pack.tar" "$LOGIN@127.0.0.1:vdrvtest.tar"
win 'tar -xf vdrvtest.tar'
# Otherwise Windows stops at a recovery screen after a few power cuts.
win 'bcdedit /set {current} bootstatuspolicy ignoreallfailures && bcdedit /set {current} recoveryenabled no' > /dev/null

failed=0
echo "test suite"
if ! limit=600 win 'cd vdrvtest\vdrv && ..\good.exe -test.v -test.timeout 580s' > "$tmp/suite" 2>&1; then
	failed=1
	tail -n 60 "$tmp/suite"
fi
echo "passed: $(grep -ac '^--- PASS' "$tmp/suite"), failed: $(grep -ac '^--- FAIL' "$tmp/suite"), skipped: $(grep -ac '^--- SKIP' "$tmp/suite")"

# A clean restart, so that the settings and files above are on the disk.
win 'shutdown /s /t 0' || true
timeout 90 tail --pid="$vm" -f /dev/null || { echo "the machine did not shut down" >&2; exit 1; }
wait "$vm" || true
boot

power normal good.exe "$cuts" || failed=1
if power nosync bad.exe 1; then
	echo "the missing Sync was not noticed: the test proves nothing" >&2
	failed=1
fi
if [ "$failed" != 0 ]; then
	echo "FAILED" >&2
	exit 1
fi
echo "all passed"
