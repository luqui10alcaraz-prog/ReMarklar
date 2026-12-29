#!/bin/sh
/bin/busybox mount -t proc none /proc
/bin/busybox --install -s /bin
export PATH=/bin
mount -t devtmpfs none /dev
mount -t sysfs none /sys
insmod /nls_utf8.ko
insmod /hfsplus.ko
if mount -t hfsplus -o nls=utf8 /dev/vda /mnt; then
 cd /mnt
 export EXTRACT_UNSAFE_SYMLINKS=1
 if tar -xf /dev/vdb; then echo EXTRACTED; fi
 sync
 cd /
 umount /mnt && echo UNMOUNTED
fi
poweroff -f
