"""Create an overlay for a *virtual* C600 test CD. No disk access in the guest
except through XNU's HFS+ driver. The target must be a prebuilt BIOS image.
"""
import argparse
import io
from pathlib import Path
import sys
import tarfile
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from cheetah.bios.cdtest import B, LIBS, startup
from cheetah.release import libs_id

X = 'System/Installation/CheetahX86'
PK = 'System/Installation/Packages'
DU = 'Applications/Utilities/Disk Utility.app/Contents/MacOS/Disk Utility'
CD = Path('sysroot/cheetah-10.0.3')
CHECK = """#!/bin/sh
T="$3"
X=/System/Installation/CheetahX86
[ "$T" = /Volumes/CheetahIDE ] && [ -f "$T/.pc-qemu-4p13" ] || exit 1
"""
POST = CHECK + """P=/private/tmp/tl.progress
echo "PC: starting tlinstall on $T" > /dev/console
echo "0000 00000 1" > "$P"
"$X/tlinstall" "$T" "$X/system.tlz" "$P" >/dev/console 2>&1
bad=$?
sync
echo "PC: tlinstall status $bad" > /dev/console
echo "1000 00000 9" > "$P"
echo "$bad" > /private/tmp/tl.done
exit "$bad"
"""
DIAG_ONLY = """# PC BIOS diagnostics. Leave the list of devices in the serial log.
/System/Library/CoreServices/pbs &
(
    echo "PC: BSD devices"
    /bin/ls /dev/disk*
    /sbin/mount
    /bin/df -k
    echo "PC: end disks"
) >/dev/console 2>&1 &
"""
UTILITY = """echo "PC: starting Disk Utility" >/dev/console
"/Applications/Utilities/Disk Utility.app/Contents/MacOS/Disk Utility"
echo "PC: Disk Utility exited $?" >/dev/console
"""
DIRECT = """# Only for an isolated QEMU guest with a disposable, premarked HFS+ volume.
T=/Volumes/CheetahIDE
i=0
while [ ! -f "$T/.pc-qemu-4p13" ] && [ $i -lt 45 ]; do sleep 1; i=$((i+1)); done
/sbin/mount
/System/Installation/Packages/OSInstall.mpkg/Contents/Resources/postflight test test "$T"
status=$?
if [ "$status" = 0 ]; then
    /System/Installation/CheetahX86/tlinstall "$T" /System/Installation/CheetahX86/system.tlz --check >/dev/console 2>&1
    status=$?
fi
if [ "$status" = 0 ] && [ -f "$T/.pc-qemu-4p13" ]; then
    # The CD normally supplies the language during installation.
    echo LANGUAGE=English > "$T/private/var/log/CDIS.custom" || status=1
    /bin/cp /System/Installation/CheetahX86/language.plist "$T/private/var/root/Library/Preferences/.GlobalPreferences.plist" || status=1
    # Match the upstream release's exclusion of this optional Java startup item.
    /bin/mv "$T/System/Library/StartupItems/JavaCleanup" "$T/Library/TenLives/JavaCleanup" || status=1
fi
sync
echo "PC: verified install status $status" >/dev/console
if [ "$status" = 0 ]; then /sbin/reboot -q; fi
while :; do sleep 60; done
"""


def make(tar, tlz, launch):
    def put(dest, body, mode=0o755):
        ti = tarfile.TarInfo(dest)
        ti.mode, ti.uid, ti.gid, ti.mtime = mode, 0, 0, 1000000000
        if isinstance(body, Path):
            ti.size = body.stat().st_size
            with body.open('rb') as f:
                tar.addfile(ti, f)
        else:
            data = body.encode('latin1')
            ti.size = len(data)
            tar.addfile(ti, io.BytesIO(data))

    s = startup((CD/'private/etc/rc.cdrom').read_bytes()).decode('latin1')
    s = s.replace(' -lt 60 ', ' -lt 6 ')
    if launch == 'diagnostic':
        if tlz is not None:
            raise ValueError('the diagnostic partition must not run a deployment')
        if s.count('Launch=/System/') != 1:
            raise ValueError('unexpected CD launch script')
        s = (s.split('Launch=/System/', 1)[0] + DIAG_ONLY + UTILITY +
             '\n\nsync\n/sbin/reboot -q\nwhile :; do sleep 60; done\n')
    elif launch == 'direct':
        if tlz is None:
            raise ValueError('direct mode requires a system TLZ')
        s = s.split('START_ATS=', 1)[0] + DIRECT
    else:
        # The release helper retries partitions of the startup disk only.
        # On BIOS PCs, probe the other disks before the GUI snapshots volumes.
        local = Path('cheetah/release/files/rc.cdrom.local').read_text()
        header, sep, _ = local.partition('# The other partitions of the drive')
        if not sep or '/sbin/autodiskmount -d' not in header:
            raise ValueError('unexpected disk arbitration startup')
        put('private/etc/rc.cdrom.local', header + 'exit 0\n')
        put('private/etc/pcscan.sh', Path(__file__).with_name('pcscan.sh'))
        scan = '/bin/sh /private/etc/pcscan.sh >/dev/console 2>&1\n'
        prefix = '/System/Library/CoreServices/pbs &\n'
        if launch == 'utility':
            prefix += UTILITY + scan
        else:
            prefix += 'if ! ' + scan + 'then\n' + UTILITY + scan + 'fi\n'
        if s.count('Launch=/System/') != 1:
            raise ValueError('unexpected installer launcher')
        s = s.replace('Launch=/System/', prefix+'Launch=/System/')
        if launch == 'scan-test':
            if tlz is not None:
                raise ValueError('scan-test has no package stage')
            s = s.split('START_ATS=', 1)[0] + """/bin/ls /dev/disk*
/bin/sh /private/etc/pcscan.sh
echo "PC: discovery status $?"
sync
/sbin/reboot -q
"""
    put('private/etc/rc.cdrom', s)
    du = B/'cheetah/recomp/i386/Disk Utility'
    getopt = B/'cheetah/recomp-hd/i386/getopt'
    libs_id.check([du, getopt], LIBS)
    put(DU, du)
    put('usr/bin/getopt', getopt)
    if tlz:
        put(X+'/system.tlz', tlz, 0o644)
        put(X+'/language.plist', Path(__file__).with_name("language.plist"), 0o644)
        put(X+'/tlinstall', B/'native/tlinstall')
        res = PK+'/OSInstall.mpkg/Contents/Resources/'
        put(res+'preflight', CHECK+'exec "$X/tlinstall" "$T" --owners\n')
        put(res+'postflight', POST)
        put(res+'OSInstall.list', (CD/(res+'OSInstall.list')).read_text().replace('BSD.pkg\n','BSD.pkg:required\n'), 0o644)
        for name in ('BSD','AdditionalPrinterDrivers'):
            put(f'{PK}/{name}.pkg/Contents/Resources/{name}.post_install', '#!/bin/sh\nexit 0\n')


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('out', type=Path)
    ap.add_argument('--tlz', type=Path)
    ap.add_argument('--launch', choices=('installer', 'utility', 'direct', 'diagnostic', 'scan-test'), default='utility')
    args = ap.parse_args()
    with tarfile.open(args.out, 'x', format=tarfile.GNU_FORMAT) as tar:
        make(tar, args.tlz, args.launch)
