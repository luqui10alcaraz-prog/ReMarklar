#!/bin/bash
# Run in WSL/Linux with an offline, checked, whole-disk template. File output only.
set -euo pipefail
base=$(cd "$(dirname "$0")" && pwd)
work=$(realpath "$1")
output=$(realpath -m "$2")
kernel=$(realpath "$3")
test ! -e "$output" && test ! -L "$output" || exit 1
cd "$work"
test -f checked.img && test "$(stat -c%s checked.img)" = 8598323200
test -f diag.hfs && test "$(stat -c%s diag.hfs)" = 1610612736
tmp=$(mktemp -d "$PWD/assemble.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
if [ ! -e acer.gz ]; then
    pigz -n -p 4 -1 -c checked.img > "$tmp/acer.gz"
    mv "$tmp/acer.gz" acer.gz
fi
test -f acer.gz
# Cache is valid only if both hashes and the file names still match.
if ! test -f verified.sha || ! test "$(wc -l <verified.sha)" = 2 || ! sha256sum -c verified.sha; then
    sha256sum checked.img acer.gz > "$tmp/sums"
    test "$(pigz -dc acer.gz | sha256sum | cut -d' ' -f1)" = "$(head -c64 "$tmp/sums")"
    cp "$tmp/sums" verified.sha
fi
ram=$tmp/ram
mkdir -p "$ram"/{bin,proc,sys,dev,tmp,modules,media}
cp root/bin/busybox "$ram/bin/"
ln -s busybox "$ram/bin/sh"
install -m755 "$base/init" "$ram/init"
awk '$2=="acer.gz"{print}' verified.sha > "$ram/source.sha"
awk '$2=="checked.img"{print $1}' verified.sha > "$ram/raw.sha"
test "$(wc -c < "$ram/raw.sha")" = 65
test -s "$ram/source.sha"
ver=6.1.0-50-686
for m in ata_piix sd_mod ehci_pci uhci_hcd usb_storage hid_generic usbhid vfat nls_cp437 nls_iso8859-1 nls_ascii nls_utf8; do
    modprobe -d "$PWD/root" -S "$ver" --show-depends "$m"
done | awk '$1=="insmod"&&!seen[$2]++{print $2}' | while read -r f; do
    cp "$f" "$ram/modules/"
    echo "/modules/$(basename "$f")"
done > "$ram/load"
(cd "$ram" && find . | cpio -o -H newc --owner=0:0 | gzip -1) > "$tmp/initrd.gz"
echo TLACER4 > "$tmp/acer.id"
fat=$tmp/acer.fat
truncate -s 1152M "$fat"
mkfs.vfat -g 64/32 -F 32 -h 3162112 -n TLACER "$fat"
tools/usr/bin/syslinux --install "$fat"
test "$(od -An -tu2 -j50 -N2 "$fat" | tr -d " ")" = 6
dd if="$fat" of="$fat" bs=512 count=1 seek=6 conv=notrunc status=none
mcopy -i "$fat" "root/boot/vmlinuz-$ver" ::vmlinuz
mcopy -i "$fat" "$tmp/acer.id" "$tmp/initrd.gz" "$base/syslinux.cfg" acer.gz ::
fsck.vfat -n "$fat"
python3 "$base/../image_usb.py" "$kernel" "$output" --root diag.hfs --mode 1024x768 --ps2-buttons --track-framebuffer --acer-menu "$fat"
