"""Build a disposable, non-journaled HFS+ fixture with a single catalog leaf.
Only accepts a new output path. Never run a catalog edit on an existing volume.
"""
import struct
import subprocess
import sys
from pathlib import Path


def pack(fmt, *values):
    return struct.pack(">"+fmt, *values)


def key(parent, name):
    return pack("HIH", 6+2*len(name), parent, len(name))+name.encode("utf-16be")


def record(folder, cnid, children, stamp):
    r = bytearray(88 if folder else 248)
    r[:12] = pack("HHII", 1 if folder else 2, 0 if folder else 2, children, cnid)
    r[12:20] = stamp*2
    r[42:44] = pack("H", 0o40755 if folder else 0o100755)
    return r


def populate(f, binary):
    def get(pos, n):
        f.seek(pos)
        return bytearray(f.read(n))

    def put(pos, data):
        f.seek(pos)
        f.write(data)

    vol = get(1024, 512)
    bs, blocks, free, start = struct.unpack_from(">IIII", vol, 40)
    if bs != 4096 or vol[:4] != b"H+\0\4" or any(vol[32:40]):
        raise ValueError("need fresh HFS+")
    catalog = int.from_bytes(vol[288:292], "big")*bs
    bitmap = int.from_bytes(vol[128:132], "big")*bs
    header = get(catalog, bs)
    if struct.unpack_from(">HIIIIH", header, 14) != (1, 1, 2, 1, 1, bs):
        raise ValueError("unexpected catalog layout")
    leaf = get(catalog+bs, bs)
    end, second, first = struct.unpack_from(">HHH", leaf, bs-6)
    if leaf[first:first+16] != key(1, "C600") or leaf[second:second+8] != key(2, ""):
        raise ValueError("unexpected catalog keys")
    root = leaf[first:second]
    root[20:24] = pack("I", 2)
    root[58:60] = pack("H", 0o40755)
    stamp = vol[16:20]
    entries = [root, leaf[second:end]]
    for ident, name in [(16, "dev"), (17, "sbin")]:
        entries.append(key(2, name)+record(True, ident, int(name=="sbin"), stamp))
    for ident, name in [(16, "dev"), (17, "sbin")]:
        entries.append(key(ident, "")+pack("HH", 3, 0)+key(2, name)[2:])
    count = (len(binary)+bs-1)//bs
    if not count or count > free or start+count >= blocks-1:
        raise ValueError("invalid fixture size")
    bits = get(bitmap, (blocks+7)//8)
    for i in range(start, start+count):
        mask = 128 >> (i % 8)
        if bits[i//8] & mask:
            raise ValueError("fixture exceeds contiguous free extent")
        bits[i//8] |= mask
    exe = record(False, 18, 0, stamp)
    exe[88:112] = pack("QIIII", len(binary), 0, count, start, count)
    entries += [key(17, "mach_init")+exe, key(18, "")+pack("HH", 4, 0)+key(17, "mach_init")[2:]]
    leaf[10:12] = pack("H", len(entries))
    header[20:24] = pack("I", len(entries))
    off = first
    for i, item in enumerate(entries+[b""]):
        struct.pack_into(">H", leaf, bs-2*i-2, off)
        leaf[off:off+len(item)] = item
        off += len(item)
    if off > bs-2*(len(entries)+1):
        raise ValueError("catalog overflow")
    vol[32:40] = pack("II", 1, 2)
    vol[48:56] = pack("II", free-count, start+count)
    vol[64:68] = pack("I", 19)
    put(bitmap, bits)
    put(catalog, header+leaf)
    put(start*bs, binary)
    put(1024, vol)
    put(bs*blocks-1024, vol)


def make(path, exe):
    with path.open("xb") as f:
        f.truncate(128*1024*1024)
    subprocess.run(["mkfs.hfsplus", "-v", "C600", str(path)], check=True)
    with path.open("r+b") as f:
        populate(f, exe.read_bytes())
    subprocess.run(["fsck.hfsplus", "-fn", str(path)], check=True)


if __name__ == "__main__":
    make(Path(sys.argv[1]), Path(sys.argv[2]))
