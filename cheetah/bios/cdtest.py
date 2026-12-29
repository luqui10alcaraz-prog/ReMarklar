"""Stage the 4P13 CD for a disposable BIOS GUI test, not for installation.
Run from project root. Extract tar only in a disposable guest. Restore HFS
metadata after unmounting the private 4 KiB block HFS+ volume.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import shutil
import stat
import struct
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from cheetah.release import hfsowners, libs_id

B = Path("build/c600")
LIBS = B/"cheetah/shared/libs.img"
CD_ID = "2eed6535e36a5cf30ef0a9dc6e4b9ef4a644ce18ff1711a6a0ffc3891e076a71"
BLOCK = 4096


def catalog(cd):
    rows = cd.tree()
    inodes = {i: (o, u, g, m) for _, o, u, g, m, _, _, i in rows if i is not None}
    return {p: inodes[h] if h is not None else (o, u, g, m)
            for p, o, u, g, m, _, h, _ in rows if p != "/" and "\0" not in p}


def read_fork(cd, offset):
    f = cd.read(offset, 80)
    size = int.from_bytes(f[:8], "big")
    data = b"".join(cd.at(cd.base + s*cd.block, c*cd.block) for s, c in cd.extents(f))
    if len(data) < size:
        raise ValueError("unsupported overflow extents")
    return data[:size]


def replacements(rows):
    pairs = {d: Path(s) for s, d in (l.split("\t") for l in (B/"install.pairs").read_text().splitlines())}
    keep = {f"/System/Library/Filesystems/{x}.fs/{x}.util" for x in ("msdos", "ufs", "cd9660", "udf")}
    want = {l.strip().split("|")[-1] for l in Path("cheetah/recomp.list").read_text().splitlines()
            if l.strip() and not l.startswith("#")}
    for p in want:
        if p.endswith("/ATSServer"):
            pairs[p] = B/"cheetah/recomp/i386/ATSServer"
    for name in ("halt", "fasthalt", "reboot"):
        pairs["/sbin/"+name] = B/"native/haltreboot"
    missing = want - (rows.keys() & pairs.keys())
    if missing:
        raise ValueError(sorted(missing))
    repl = {p: f for p, f in pairs.items() if p in rows and stat.S_ISREG(rows[p][3]) and p not in keep}
    # /private/etc/rc calls it even on the CD. The binary is in the BSD package.
    repl["/usr/bin/getopt"] = pairs["/usr/bin/getopt"]
    libs_id.check(repl.values(), LIBS)
    print(len(repl), "program paths")
    repl["/mach_kernel"] = B/"mach_kernel"
    repl["/System/Library/CheetahX86/libs.img"] = LIBS
    repl["/private/etc/rc.cdrom.local"] = Path("cheetah/release/files/rc.cdrom.local")
    return repl


def startup(data):
    # Same launch order as release/build_installer.py. No postflight.
    s = data.decode("latin1")
    for old, new in [
        ("if [ -f /System/Installation/CDIS/preheat.sh ]; then", "if false; then"),
        ("\nkextd\n", "\nkextd & KP=$!; i=0; while kill -0 $KP 2>/dev/null && [ $i -lt 60 ]; do sleep 1; i=$((i+1)); done\n"),
        ("\nmount_volfs /.vol\n", "\nmount_volfs /.vol\nDEBUGDEST=LOG_AUTHPRIV /System/Library/CoreServices/SecurityServer &\n"),
        ("\nsleep 5\n", "\n"),
        ('if [ -f "${START_PBS}" ]; then', "if false; then"),
    ]:
        if s.count(old) != 1:
            raise ValueError(old)
        s = s.replace(old, new)
    return s.replace("BootType=", "set -x\nBootType=", 1).encode("latin1")


def archive(cd, output):
    rows = catalog(cd)
    repl = replacements(rows)
    for p in ("/.vol", "/Volumes", "/System/Library/CheetahX86"):
        rows.setdefault(p, (None, 0, 0, stat.S_IFDIR | 0o755))
    for p in repl:
        rows.setdefault(p, (None, 0, 0, stat.S_IFREG | (0o644 if p.endswith("libs.img") else 0o755)))
    patches = json.loads(Path("cheetah/release/installer_patches.json").read_text())
    with tarfile.open(output, "x", format=tarfile.GNU_FORMAT) as tar:
        for p in sorted(rows, key=lambda k: (stat.S_ISLNK(rows[k][3]), k.count("/"), k)):
            o, u, g, m = rows[p]
            t = tarfile.TarInfo(p[1:])
            t.uid, t.gid, t.mode = u, g, stat.S_IMODE(m)
            t.mtime = int.from_bytes(cd.read(o-20, 4), "big") - 2082844800 if o else 1000000000
            if stat.S_ISDIR(m):
                t.type = tarfile.DIRTYPE
                tar.addfile(t)
                continue
            if stat.S_ISLNK(m):
                t.type = tarfile.SYMTYPE
                t.linkname = read_fork(cd, o+56).decode()
                tar.addfile(t)
                continue
            if not stat.S_ISREG(m):
                raise ValueError(p)
            if p in repl:
                data = repl[p].read_bytes()
            else:
                data = read_fork(cd, o+56)
                if p == "/private/etc/rc.cdrom":
                    data = startup(data)
                for item in patches:
                    if item["path"] != p:
                        continue
                    for patch in item["patches"]:
                        a, old, new = patch["offset"], bytes.fromhex(patch["old"]), bytes.fromhex(patch["new"])
                        if data[a:a+len(old)] != old or len(old) != len(new):
                            raise ValueError(p)
                        data = data[:a] + new + data[a+len(old):]
            resource = read_fork(cd, o+136) if o else b""
            if resource:
                if p in repl:
                    raise ValueError("replacement with resource fork: " + p)
                data += bytes(-len(data) % BLOCK) + resource
            t.size = len(data)
            tar.addfile(t, io.BytesIO(data))
    print(len(rows), "entries")


def fork(size, extents):
    if len(extents) > 8 or sum(c for _, c in extents) != (size+BLOCK-1)//BLOCK:
        raise ValueError("bad fork allocation")
    header = struct.pack(">QII", size, 0, sum(c for _, c in extents))
    return (header + b"".join(struct.pack(">II", *e) for e in extents)).ljust(80, b"\0")


def restore(cd, raw, output):
    if not raw.is_file():
        raise ValueError("expected an unmounted private image file")
    with output.open("xb") as dst, raw.open("rb") as src:
        shutil.copyfileobj(src, dst)
    target = hfsowners.Volume(str(output), True)
    if target.base or target.block != BLOCK:
        raise ValueError("expected raw 4 KiB HFS+")
    rows = catalog(target)
    count = 0
    for p, (o, u, g, m) in catalog(cd).items():
        q, _, _, mode = rows[p]
        if stat.S_IFMT(m) != stat.S_IFMT(mode):
            raise ValueError(p)
        target.write(q, struct.pack(">II", u, g))
        target.write(q+10, struct.pack(">H", m))
        if not stat.S_ISREG(m):
            continue
        target.write(q+16, cd.read(o+16, 32))
        resource = read_fork(cd, o+136)
        if not resource:
            continue
        n = int.from_bytes(cd.read(o+56, 8), "big")
        left = (n+BLOCK-1)//BLOCK
        if read_fork(target, q+56) != read_fork(cd, o+56) + bytes(-n % BLOCK) + resource:
            raise ValueError("unexpected contents: " + p)
        data, rsrc = [], []
        for start, blocks in target.extents(target.read(q+56, 80)):
            take = min(blocks, left)
            if take:
                data.append((start, take))
            if take < blocks:
                rsrc.append((start+take, blocks-take))
            left -= take
        target.write(q+56, fork(n, data) + fork(len(resource), rsrc))
        if read_fork(target, q+136) != resource:
            raise ValueError("resource mismatch: " + p)
        count += 1
    target.f.close()
    print(count, "resource forks restored")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("iso", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--restore", type=Path, metavar="RAW_HFS")
    a = ap.parse_args()
    with a.iso.open("rb") as f:
        digest = hashlib.sha256()
        for chunk in iter(lambda: f.read(1048576), b""):
            digest.update(chunk)
    if digest.hexdigest() != CD_ID:
        ap.error("expected the tested 4P13 CD")
    vol = hfsowners.Volume(str(a.iso))
    if a.restore:
        restore(vol, a.restore, a.output)
    else:
        archive(vol, a.output)
