"""Check two serial logs from --launch scan-test and the normal installer overlay."""
from pathlib import Path
import re
import sys
import tarfile
import subprocess


def verify(log, mounted):
    s = Path(log).read_bytes().replace(b'\r', b'').decode('latin1')
    root = re.search(r'BSD root: (disk\d+)s\d+', s)[1]
    assert f'PC: exclude /dev/{root}\n' in s
    whole = re.findall(r'^PC: whole /dev/(disk\d+)$', s, re.M)
    assert whole and root not in whole
    assert f'PC: discovery status {0 if mounted else 1}\n' in s
    assert '\ndone\n' in s
    if mounted:
        assert len(whole) == 2
        name = re.search(r'^PC: HFS mounted (/dev/disk\d+s\d+)$', s, re.M)[1]
        assert f'{name} on /Volumes/CheetahIDE ' in s
    else:
        assert 'PC: HFS mounted' not in s and 'PC: request HFS mount' not in s
        assert 'PC: no mounted HFS target' in s
    print(log, 'OK', root, whole)


def launch(archive):
    with tarfile.open(archive) as t:
        rc = t.extractfile('private/etc/rc.cdrom').read().decode('latin1')
        assert t.extractfile('private/etc/pcscan.sh').read() == Path(__file__).with_name('pcscan.sh').read_bytes()
    # Exercise the dispatch logic without invoking any device tools on the host.
    block = rc.split('/System/Library/CoreServices/pbs &\n')[1].split('Launch=/System/')[0]
    cmds = {'/bin/sh /private/etc/pcscan.sh >/dev/console 2>&1': 'scan',
            '"/Applications/Utilities/Disk Utility.app/Contents/MacOS/Disk Utility"': 'echo utility'}
    code = []
    for line in block.splitlines():
        if line.startswith('echo ') or not line.strip():
            continue
        for old, new in cmds.items():
            line = line.replace(old, new)
        assert line in ('if ! scan', 'then', 'echo utility', 'scan', 'fi')
        code.append(line)
    for status, expected in ((0, ['scan']), (1, ['scan', 'utility', 'scan'])):
        sh = f'scan() {{ echo scan; return {status}; }}\n' + '\n'.join(code)
        result = subprocess.run(['sh', '-c', sh], text=True, capture_output=True)
        assert result.stdout.splitlines() == expected
    print('installer dispatch OK')


if __name__ == '__main__':
    verify(sys.argv[1], True)
    verify(sys.argv[2], False)
    launch(sys.argv[3])
