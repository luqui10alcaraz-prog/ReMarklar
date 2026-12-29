"""Build a private raw BIOS test image. Only creates new regular files."""
import argparse
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = 0x100000
BLOCK = 32768
DEFAULT = "rd=disk0s2 -v keepconsole=1 notsc=1 noturbo=1 fbwc=0 gpuswap=0 nonew=1"


def flatten(b):
    magic, cpu, _, kind, count, size, _ = struct.unpack_from("<7I", b)
    if (magic, cpu, kind) != (0xfeedface, 7, 2) or size > len(b)-28:
        raise ValueError("expected thin i386 Mach-O executable")
    pos, entry, segments = 28, None, []
    for _ in range(count):
        cmd, n = struct.unpack_from("<II", b, pos)
        if n < 8 or pos+n > 28+size:
            raise ValueError("bad load command")
        if cmd == 1:
            if n < 56:
                raise ValueError("short segment")
            va, vs, off, fs, _, prot = struct.unpack_from("<6I", b, pos+24)
            if va < BASE or va+vs > 64*1024*1024 or fs > vs or off+fs > len(b):
                raise ValueError("bad segment")
            if any(va < end and lo < va+vs for lo, end, *_ in segments):
                raise ValueError("overlapping segments")
            segments.append((va, va+vs, off, fs, prot))
        elif cmd == 5:
            if n < 80 or entry is not None or struct.unpack_from("<II", b, pos+8) != (1, 16):
                raise ValueError("bad thread state")
            entry, = struct.unpack_from("<I", b, pos+56)
        pos += n
    if pos != 28+size or not entry or not any(
            lo <= entry < lo+fs and prot & 4 for lo, _, _, fs, prot in segments):
        raise ValueError("invalid entry")
    end = max(s[1] for s in segments)
    flat = bytearray((end-BASE+BLOCK-1)//BLOCK*BLOCK)
    for lo, _, off, fs, _ in segments:
        flat[lo-BASE:lo-BASE+fs] = b[off:off+fs]
    if flat[:28+size] != b[:28+size]:
        raise ValueError("missing mapped header")
    return flat, entry, end


def fix_ps2_buttons(kernel, flat):
    """Only the BIOS copy of the pinned TenLives v1.0 kernel.
    ApplePS2Mouse inverts bits 0..2 of packet[0]. IOHIPointing expects
    active-high button bits. Keep the AND mask and remove only NOT ESI.
    """
    sha = "5c585e66e2725d7d61a00d0d060dc451db0261fe5ee95ea1f548ea4cffd87a02"
    start = 0x2c60b0 - BASE  # ApplePS2Mouse::dispatchRelativePointerEventWithPacket
    code = bytes.fromhex("55 89e5 53 57 56 83ec0c 8b450c 0fb638 89fe f7d6 83e607 89fb")
    if hashlib.sha256(kernel).hexdigest() != sha or flat[start:start+len(code)] != code:
        raise ValueError("PS/2 fix requires the verified TenLives 1.0 i386 kernel")
    flat[start+17:start+19] = bytes.fromhex("90 90")


def partition(kind, start, size, active=False):
    return struct.pack("<B3sB3sII", 128 if active else 0, b"\xfe\xff\xff",
                       kind, b"\xfe\xff\xff", start, size)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("kernel", type=Path)
    p.add_argument("image", type=Path)
    p.add_argument("--root", type=Path, help="raw HFS+ volume")
    p.add_argument("--args", default=DEFAULT)
    p.add_argument("--mode", choices=["800x600", "1024x768", "640x480"], default="800x600")
    p.add_argument("--ps2-buttons", action="store_true",
                   help="correct inverted PS/2 mouse buttons in the BIOS boot copy only")
    a = p.parse_args()
    kernel = a.kernel.read_bytes()
    flat, entry, end = flatten(kernel)
    if a.ps2_buttons:
        fix_ps2_buttons(kernel, flat)
    args = a.args.encode("ascii")
    if len(args) > 159 or 0 in args:
        p.error("boot args exceed KERNBOOTSTRUCT")
    width, height = a.mode.split("x")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp/"args.bin").write_bytes(args)
        for part in ("mbr", "boot"):
            subprocess.run(["nasm", "-fbin", f"-DENTRY={entry}", f"-DKEND={end}",
                            f"-DWIDTH={width}", f"-DHEIGHT={height}",
                            str(HERE/(part+".asm")), "-o", part], cwd=tmp, check=True)
        mbr, boot = (tmp/"mbr").read_bytes(), (tmp/"boot").read_bytes()
    first = 2048
    second = first + ((len(boot)+len(flat)+BASE-1)//BASE)*2048
    mbr += partition(0xab, first, second-first, True)
    if a.root:
        length = a.root.stat().st_size
        with a.root.open("rb") as f:
            f.seek(1024)
            if f.read(2) != b"H+" or length % 512:
                p.error("expected sector-aligned HFS+ volume")
        mbr += partition(0xaf, second, length//512)
    with a.image.open("xb") as out:
        out.write(mbr.ljust(510, b"\0")+b"\x55\xaa")
        out.seek(first*512)
        out.write(boot)
        out.write(flat)
        out.seek(second*512)
        if a.root:
            import shutil
            with a.root.open("rb") as f:
                shutil.copyfileobj(f, out)
        out.truncate((out.tell()+BASE-1)//BASE*BASE)
    print(f"{a.image}: entry={entry:#x} end={end:#x} s2 LBA={second}")


if __name__ == "__main__":
    main()
