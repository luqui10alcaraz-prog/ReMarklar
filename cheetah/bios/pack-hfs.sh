#!/usr/bin/env bash
# Populate only a private raw HFS+ file in a disposable Linux VM. Never mount it on the host.
set -euo pipefail
: "${TL_LINUX:?set TL_LINUX to the Linux helper folder containing boot/ and ram/}"
[[ -f $1 && ! -L $1 && -f $2 && ! -L $2 && ! $1 -ef $2 ]] || exit 2
img=$(realpath "$1")
archive=$(realpath "$2")
[[ $img != *,* && $archive != *,* ]] || exit 2
[[ $(dd if="$img" bs=1 skip=1024 count=2 status=none) == H+ ]] || exit 2
tmp=$(mktemp -d)
trap 'rm -f "$tmp/ram.cpio" "$tmp/log"; rmdir "$tmp"' EXIT
kernel=("$TL_LINUX"/boot/vmlinuz-*)
[[ ${#kernel[@]} == 1 && -f ${kernel[0]} && -x $TL_LINUX/ram/init && -x $TL_LINUX/ram/bin/busybox ]] || exit 2
(cd "$TL_LINUX/ram" && find . | cpio -o -H newc --owner=0:0 >"$tmp/ram.cpio")
timeout 400 qemu-system-x86_64 -machine pc,accel=kvm:tcg -nodefaults -m 1024 -smp 2 -nic none \
    -display none -serial stdio -kernel "${kernel[0]}" -initrd "$tmp/ram.cpio" \
    -append "console=ttyS0 quiet panic=-1" -drive if=virtio,file="$img",format=raw \
    -drive if=virtio,file="$archive",format=raw,readonly=on -no-reboot </dev/null | tee "$tmp/log"
grep -q '^EXTRACTED' "$tmp/log"
grep -q '^UNMOUNTED' "$tmp/log"
fsck.hfsplus -fn "$img"
