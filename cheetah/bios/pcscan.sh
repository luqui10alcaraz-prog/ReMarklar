#!/bin/sh
# Cheetah CD, after autodiskmount starts and before Installer creates its list.
# Run synchronously, never while Disk Utility is editing the partition map.
mounts=/private/tmp/tl-pc-mounts.$$
/sbin/mount > "$mounts" || exit 2
root=
while read dev on at rest; do
    [ "$at" = / ] && root="$dev"
done < "$mounts"
/bin/rm -f "$mounts"
case "$root" in /dev/disk[0-9]*s[0-9]*) source=${root%s*} ;; *) echo "PC: unknown installer root $root"; exit 2 ;; esac
echo "PC: exclude $source"
probe=/System/Library/Filesystems/hfs.fs/hfs.util
[ -x "$probe" ] || exit 2
for pass in 1 2 3 4; do
    [ "$pass" = 1 ] || /bin/sleep 2
    all="$(/sbin/mount)" || exit 2
    hfs="$(/sbin/mount -t hfs)" || exit 2
    found=0
    pending=0
    for disk in /dev/disk[0-9]*; do
        [ -b "$disk" ] || continue
        [ "$disk" != "$source" ] || continue
        case "${disk#/dev/disk}" in *[!0-9]*) continue ;; esac
        [ "$pass" != 1 ] || echo "PC: whole $disk"
        for s in "$disk"s[0-9]*; do
            [ -b "$s" ] || continue
            name=${s#/dev/}
            # Probing a mounted HFS device can return 247 (busy).
            # Trust the filtered mount table before probing raw slices.
            case "$hfs" in
                *"$s on /Volumes/"*) echo "PC: HFS mounted $s"; found=1; continue ;;
            esac
            case "$all" in *"$s on "*) continue ;; esac
            "$probe" -p "$name" fixed readonly >/dev/null 2>&1
            rc=$?
            if [ "$rc" != 255 ]; then
                [ "$pass" != 1 ] || echo "PC: skip $s probe=$rc"
                continue
            fi
            pending=1
            if [ "$pass" = 2 ] || [ "$pass" = 3 ]; then
                echo "PC: request HFS mount $name"
                /usr/sbin/disktool -m "$name"
            fi
        done
    done
    if [ "$found" = 1 ] && [ "$pending" = 0 ]; then break; fi
done
/sbin/mount
[ "$found" = 1 ] && exit 0
echo "PC: no mounted HFS target, open Drive Setup"
exit 1
