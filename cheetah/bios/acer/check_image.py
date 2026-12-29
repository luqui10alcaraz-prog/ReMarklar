"""Read-only checks for the TravelMate USB and pre-boot IDE image, including a larger raw IDE test file."""
import argparse
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from cheetah.bios.cdtest import catalog, read_fork
from cheetah.release.hfsowners import Volume

MIB = 1 << 20


def check(condition, message):
    if not condition:
        raise ValueError(message)


class Disk(Volume):
    def find(self):
        mbr = self.at(0, 512)
        check(mbr[510:] == b'\x55\xaa', 'bad MBR signature')
        self.parts = [struct.unpack_from('<B3xB3xII', mbr, 446 + 16*i) for i in range(4)]
        check(self.parts[0] == (128, 0xab, 2048, 14336), 'bad active boot partition')
        check(self.parts[1][:3] == (0, 0xaf, 16384), 'bad HFS+ start')
        return 8 * MIB


def verify(path, usb):
    check(path.is_file(), 'regular image files only')
    disk = Disk(path)
    try:
        check(disk.parts[3] == (0, 0, 0, 0), 'unexpected fourth partition')
        length = (1536 if usb else 8192) * MIB
        check(disk.parts[1][3]*512 == length, 'bad HFS+ size')
        boot = disk.at(MIB, 8192)
        check(boot[2:4] == b'TL' and b' -v ' in boot and b'keepconsole' not in boot, 'boot2 or verbose mode')
        check((b'TravelMate 250' in boot) == usb, 'incorrect menu')
        check((b'internalroot=1' in boot) != usb and (b'ahciwrite=1' in boot) != usb, 'unexpected root flags')
        vh = disk.at(disk.base+1024, 512)
        check(int.from_bytes(vh[44:48], 'big')*disk.block == length, 'HFS+ bounds')
        check(int.from_bytes(vh[4:8], 'big') & 0x100, 'unclean HFS+ volume')
        files = catalog(disk)

        def contents(name):
            return read_fork(disk, files[name][0]+56)

        def i386(name):
            check(files[name][3] & 0o111, 'not executable: '+name)
            check(contents(name)[:8] == struct.pack('<II', 0xfeedface, 7), 'not i386: '+name)

        if usb:
            check(path.stat().st_size == 2696*MIB, 'wrong USB size')
            check(disk.parts[2] == (0, 12, 3162112, 2359296), 'FAT32 MBR')
            start = disk.parts[2][2]*512
            bpb = disk.at(start, 512)
            check(bpb[510:] == b'\x55\xaa' and bpb[82:90] == b'FAT32   ', 'VBR')
            check(struct.unpack_from('<II', bpb, 28) == disk.parts[2][2:], 'BPB length/start')
            check(disk.at(start+6*512, 512) == bpb, 'VBR backup')
            i386('/Applications/Utilities/Disk Utility.app/Contents/MacOS/Disk Utility')
            i386('/usr/bin/getopt')
            rc = contents('/private/etc/rc.cdrom')
            check(b'/MacOS/Disk Utility"' in rc and b'Launch=/System' not in rc and b'/sbin/reboot -q' in rc, 'diagnostic launch')
        else:
            check(path.stat().st_size >= 8200*MIB and disk.parts[2] == (0, 0, 0, 0), 'bad IDE partitioning')
            check(vh == disk.at(disk.base+length-1024, 512), 'HFS+ alternate header')
            check(not any(vh[352:432]), 'unexpected HFS+ attribute tree')
            i386('/sbin/init')
            check('/System/Library/CheetahX86/libs.img' in files and '/mach_kernel' in files, 'missing translation libraries or kernel')
            check(contents('/private/var/log/CDIS.custom').strip() == b'LANGUAGE=English', 'installer language')
            check('/private/var/root/Library/Preferences/.GlobalPreferences.plist' in files, 'missing language preferences')
        print(path.name, 'OK', len(files), 'catalog paths', disk.parts)
    finally:
        disk.f.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('kind', choices=('usb', 'ide'))
    parser.add_argument('image', type=Path)
    args = parser.parse_args()
    verify(args.image, args.kind == 'usb')
