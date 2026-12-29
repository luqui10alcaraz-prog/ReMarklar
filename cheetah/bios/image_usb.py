"""Build a new BIOS image with an HFS+ root identifier for IDE or USB.
The volume mark distinguishes the startup disk from other HFS+ disks.
Use -v without keepconsole so the console hands the display over to Aqua.
"""
import argparse
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = 0x100000
BLOCK = 32768
DEFAULT = "rd=disk0s2 -v notsc=1 noturbo=1 fbwc=0 gpuswap=0"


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
    """Only the BIOS copy of the pinned TenLives v1.0 kernel."""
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
    p.add_argument("--track-framebuffer", action="store_true",
                   help="reserve the VBE shadow buffers and enable XNU dirty-page tracking")
    p.add_argument("--acer-menu", type=Path, metavar="FAT32",
                   help="add the Acer Linux installer as a third primary partition")
    p.add_argument("--boot-ide", type=Path, metavar="HFS_IMAGE",
                   help="boot only, find the installed IDE volume by the mark of this raw HFS+ file")
    p.add_argument("--ich4-piix", action="store_true", help="ICH4-M AppleATAPIIX default timings")
    a = p.parse_args()
    if a.ich4_piix and not a.boot_ide:
        p.error("--ich4-piix requires --boot-ide")
    if a.boot_ide:
        if a.root or a.acer_menu or not a.boot_ide.is_file() or a.args != DEFAULT:
            p.error("--boot-ide takes a regular HFS+ image without --root, --acer-menu or custom args")
        # rd=self has no fallback to a potentially unrelated disk0s2.
        a.args = DEFAULT.replace("rd=disk0s2", "rd=self")
    kernel = a.kernel.read_bytes()
    flat, entry, end = flatten(kernel)
    if a.ich4_piix:
        from ich4_piix import apply
        apply(kernel, flat)
        a.args += " nonew=1"
    if a.ps2_buttons:
        fix_ps2_buttons(kernel, flat)
    if any(x.startswith("shadow=") for x in a.args.split()):
        p.error("use --track-framebuffer so boot2 reserves the memory")
    if a.track_framebuffer:
        a.args += " shadow=0x00000000"
    args = a.args.encode("ascii")
    if len(args) > 159 or 0 in args:
        p.error("boot args exceed KERNBOOTSTRUCT")
    width, height = a.mode.split("x")
    root_defs = []
    if a.acer_menu and (not a.root or not a.acer_menu.is_file()):
        p.error("the Acer menu requires HFS+ and a regular FAT32 image")
    if a.root or a.boot_ide:
        with (a.root or a.boot_ide).open("rb") as f:
            f.seek(1024)
            v = f.read(512)
        if len(v) != 512 or v[:2] != b"H+":
            p.error("expected HFS+ root")
        x, y = 0x811c9dc5, 0x01000193
        for i in (*range(16,20), *range(40,48), *range(104,112)):
            x = ((x ^ v[i]) * 0x01000193) & 0xffffffff
            y = ((y + v[i]) * 0x9e3779b1) & 0xffffffff
            y ^= y >> 15
        root_defs = [f"-DROOT_A={x}", f"-DROOT_C={y}"]
    if a.boot_ide:
        root_defs.append("-DEXTERNAL_IDE_ROOT=1")
    if a.acer_menu:
        root_defs.extend(["-DACER_MENU=1", "-I"+str(HERE)+"/"])
    if a.track_framebuffer:
        root_defs.append("-DBIOS_SHADOW=1")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp/"args.bin").write_bytes(args)
        for part in ("mbr", "boot"):
            subprocess.run(["nasm", "-fbin", f"-DENTRY={entry}", f"-DKEND={end}",
                            f"-DWIDTH={width}", f"-DHEIGHT={height}", *root_defs,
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
    if a.acer_menu:
        third = second + length//512
        with a.acer_menu.open("rb") as fat:
            bpb = fat.read(512)
        count = a.acer_menu.stat().st_size//512
        if bpb[510:] != b"\x55\xaa" or bpb[82:90] != b"FAT32   " or struct.unpack_from("<II", bpb, 28) != (third, count):
            p.error("expected a FAT32 partition with the correct LBA and sector count")
        mbr += partition(0x0c, third, count)
    with a.image.open("xb") as out:
        out.write(mbr.ljust(510, b"\0")+b"\x55\xaa")
        out.seek(first*512)
        out.write(boot)
        out.write(flat)
        out.seek(second*512)
        if a.root:
            with a.root.open("rb") as f:
                # Preserve empty regions when provisioning a large, blank QEMU disk.
                while chunk := f.read(BASE):
                    if chunk.count(0) == len(chunk):
                        out.seek(len(chunk), 1)
                    else:
                        out.write(chunk)
        if a.acer_menu:
            import shutil
            with a.acer_menu.open("rb") as fat:
                shutil.copyfileobj(fat, out, BASE)
        out.truncate((out.tell()+BASE-1)//BASE*BASE)
    print(f"{a.image}: entry={entry:#x} end={end:#x} s2 LBA={second} args={a.args}")


if __name__ == "__main__":
    main()