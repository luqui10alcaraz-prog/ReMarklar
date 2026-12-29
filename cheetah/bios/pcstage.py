"""Create a complete, local-only TLZ2 for the C600 virtual IDE experiment.

Inputs are the unpacked 4P13 CD plus the Essentials, BSD and printer payloads,
AppleDouble tree from unpax and the separate --pentium3 translation output.
No device access. Run in the root of the Linux/WSL build tree.
"""
import argparse
import ctypes
import json
import os
from pathlib import Path
import stat
import struct
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from cheetah.release import libs_id, textpatches
from cheetah.bios.cdtest import B, LIBS

FULL = Path('sysroot/cheetah-10.0.3-full')
MB = 1 << 20
lz4 = ctypes.CDLL('liblz4.so.1')
lz4.LZ4_compress_default.argtypes = (ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int)


def packed(data):
    buf = ctypes.create_string_buffer(MB)
    for start in range(0, len(data), MB):
        raw = bytes(data[start:start+MB])
        n = lz4.LZ4_compress_default(raw, buf, len(raw), len(raw)-1)
        if n:
            yield struct.pack('<I', n) + buf.raw[:n]
        else:
            yield struct.pack('<I', len(raw) | 0x80000000) + raw


def translated():
    repl = {dst: Path(src) for src, dst in (l.split('\t') for l in
            (B/'install.pairs').read_text().splitlines()) if not dst.startswith('/System/Installation/')}
    ats = next(l for l in Path('cheetah/recomp.list').read_text().splitlines() if l.endswith('/ATSServer'))
    repl[ats] = B/'cheetah/recomp/i386/ATSServer'
    repl['/usr/libexec/ppcx-launch'] = B/'cheetah/recomp-rc/progs/usr__libexec__ppcx-launch/i386/ppcx-launch'
    repl['/System/Library/Frameworks/Carbon.framework/Versions/A/Support/LaunchCFMApp'] = B/'cheetah/cfm/i386/LaunchCFMApp'
    libs_id.check(repl.values(), LIBS)
    print('translated paths', len(repl), flush=True)
    for d, n in [('/sbin/reboot','haltreboot'), ('/sbin/halt','haltreboot'), ('/sbin/fasthalt','haltreboot'),
                 ('/sbin/dmesg','dmesg'), ('/usr/sbin/netstat','netstat'),
                 ('/usr/libexec/tenlives-swap','swapfiles'), ('/usr/libexec/tenlives-translate','tenlives-translate')]:
        repl[d] = B/'native'/n
    repl['/mach_kernel'] = B/'mach_kernel'
    repl['/System/Library/CheetahX86/libs.img'] = LIBS
    return repl


def entries(ad):
    repl = translated()
    edits = {e['path'] for e in json.loads(Path('cheetah/release/file_edits.json').read_text())}
    sources = {}
    for base, ds, fs in os.walk(FULL):
        parent = Path(base).relative_to(FULL)
        ds[:] = sorted(d for d in ds if str(parent/d) not in ('System/Installation','[HFS+ Private Data]'))
        for name in ds + fs:
            p = '/'+str(parent/name)
            sources[p] = Path(base)/name
    for dst, src in json.loads(Path('cheetah/release/copies.json').read_text()).items():
        sources[dst] = FULL/src.lstrip('/')
    sources.setdefault('/System/Library/CheetahX86', None)
    for d in repl:
        sources.setdefault(d, None)
    for p in sorted(sources):
        f = sources[p]
        s = f.lstat() if f else None
        mode, uid, gid = (stat.S_IMODE(s.st_mode), s.st_uid, s.st_gid) if s else (0o755, 0, 0)
        link, data = '', b''
        if p in repl:
            kind = 'f'
            data = repl[p].read_bytes()
            mode = 0o644 if p.endswith('libs.img') or p == '/mach_kernel' else mode | 0o555
        elif not f or stat.S_ISDIR(s.st_mode):
            kind = 'd'
        elif stat.S_ISLNK(s.st_mode):
            kind, link = 'l', os.readlink(f)
        elif stat.S_ISREG(s.st_mode):
            kind, data = 'f', f.read_bytes()
            if p in textpatches.EDITS:
                data = textpatches.patched(p, data)
            if p in edits:
                data = textpatches.edited(p, data)
        else:
            raise ValueError(p)
        if p.startswith(('/Applications/', '/Library/')) and gid == 0 and not mode & 0o6000:
            gid, mode = 80, mode | 0o20
        yield kind, p, mode, uid, gid, data, link
    for item in sorted(ad.rglob('AD_*')):
        if not item.is_file():
            continue
        data = item.read_bytes()
        p = '/' + str(item.relative_to(ad)).replace('/AD_', '/')
        if data[:4] != b'\x00\x05\x16\x07':
            raise ValueError(item)
        count = struct.unpack_from('>H', data, 24)[0]
        length = sum(n for t, _, n in struct.iter_unpack('>III', data[26:26+12*count]) if t == 2)
        yield 'a', p, 0, 0, 0, data, str(length)
    for path in ('bin','cores','dev','etc','mach','mach_kernel','private','sbin','tmp','usr','var','Volumes'):
        yield 'i', '/'+path, 0, 0, 0, b'', ''


def write(dst, ad):
    rows, blocks, data = [], [], bytearray()

    def block(b, index=False):
        pos = dst.tell()
        for part in packed(b):
            dst.write(part)
        n = dst.tell()-pos
        if n == len(b) and not index:
            dst.seek(pos)
            dst.write(b)
        return struct.pack('<QII', pos, n, len(b))

    dst.seek(16+256*16)
    for kind, path, mode, uid, gid, contents, link in entries(ad):
        if any(c in path+link for c in '\t\n\0') or '..' in path.split('/'):
            raise ValueError(path)
        row = f'{kind}\t{mode:o}\t{uid}\t{gid}\t{len(contents)}\t{zlib.crc32(contents):x}\t0\t-\t{path}'
        rows.append(row + ('\t'+link if link else '') + '\n')
        data.extend(contents)
        if len(data) >= 32*MB:
            blocks.append(block(data))
            data.clear()
    if data:
        blocks.append(block(data))
    blocks.insert(0, block(''.join(rows).encode(), True))
    if not 2 <= len(blocks) <= 256:
        raise ValueError('invalid number of TLZ2 blocks')
    print('records', len(rows), 'blocks', len(blocks), 'bytes', dst.tell())
    dst.seek(0)
    dst.write(struct.pack('<4sIII', b'TLZ2', 2, len(blocks), 0) + b''.join(blocks))


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('output', type=Path)
    ap.add_argument('--ad', type=Path, default=Path('ad'))
    opts = ap.parse_args()
    if not opts.ad.is_dir():
        ap.error('missing AppleDouble tree')
    with opts.output.open('xb') as dst:
        write(dst, opts.ad)
