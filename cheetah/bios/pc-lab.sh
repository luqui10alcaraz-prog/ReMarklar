#!/usr/bin/env bash
# Usage: bash cheetah/bios/pc-lab.sh CD.iso NEW_DIR [utility|installer|direct]
# Operate inside a native Linux build tree, after unpax, build.sh and translate.py --pentium3.
set -euo pipefail
iso=$(realpath "$1")
dir=$(realpath -m "$2")
mode=${3:-installer}
case "$mode" in utility|installer|direct) ;; *) exit 2;; esac
cd "$(dirname "$0")/../.."
B=build/c600
S=cheetah/bios
mkdir "$dir"
bash "$S/build-install.sh"
python3 "$S/cdtest.py" "$iso" "$dir/cd.tar"
truncate -s 2048M "$dir/raw.hfs"
mkfs.hfsplus -v "Mac OS X Install CD" "$dir/raw.hfs"
bash "$S/pack-hfs.sh" "$dir/raw.hfs" "$dir/cd.tar"
python3 "$S/cdtest.py" "$iso" "$dir/media.hfs" --restore "$dir/raw.hfs"
python3 "$S/pcstage.py" "$dir/system.tlz"
python3 "$S/pcmedia.py" "$dir/update.tar" --tlz "$dir/system.tlz" --launch "$mode"
bash "$S/pack-hfs.sh" "$dir/media.hfs" "$dir/update.tar"
echo "C600 4P13 disposable QEMU target" > "$dir/.pc-qemu-4p13"
tar -C "$dir" -cf "$dir/mark.tar" .pc-qemu-4p13
truncate -s 3072M "$dir/target.hfs"
mkfs.hfsplus -c a=0 -v CheetahIDE "$dir/target.hfs"
bash "$S/pack-hfs.sh" "$dir/target.hfs" "$dir/mark.tar"
args='rd=disk0s2 -v notsc=1 noturbo=1 fbwc=0 gpuswap=0'
python3 "$S/image_usb.py" "$B/mach_kernel" "$dir/media.img" --root "$dir/media.hfs" --mode 1024x768 --ps2-buttons --args "$args internalroot=1 ahciwrite=1"
python3 "$S/image_usb.py" "$B/mach_kernel" "$dir/target.img" --root "$dir/target.hfs" --mode 1024x768 --ps2-buttons --args "$args internalroot=1" --track-framebuffer
# No block devices from the host. Keep sector 0 and the 0xAB partition intact throughout installation.
cd "$dir"
qemu-system-i386 -machine pc,accel=tcg -cpu pentium3,-apic -m 384 -smp 1 -nodefaults -nic none \
    -vga std -no-reboot -serial file:install.log -debugcon file:boot.log \
    -drive file=media.img,if=none,id=installer,format=raw,snapshot=on -device ide-hd,drive=installer,bus=ide.1,unit=0,bootindex=1 \
    -drive file=target.img,if=none,id=internal,format=raw,cache=writeback -device ide-hd,drive=internal,bus=ide.0,unit=0,bootindex=2
if [[ "$mode" == direct ]]; then
    grep -q '^PC: verified install status 0' install.log
    grep -q '^done' install.log
fi
