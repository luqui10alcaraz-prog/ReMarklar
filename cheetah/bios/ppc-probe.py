"""Wrap the probe's raw big-endian code in a static PPC Mach-O."""
import struct
import sys
from pathlib import Path

code = Path(sys.argv[1]).read_bytes()
if not 0 < len(code) <= 4096:
    raise ValueError("invalid probe size")
base = 0x100000
entry = base + 4096
seg = struct.pack(">II16s8I", 1, 124, b"__TEXT", base, 8192, 0, 8192, 7, 5, 1, 0)
seg += struct.pack(">16s16s9I", b"__text", b"__TEXT", entry, len(code), 4096, 2,
                   0, 0, 0x80000400, 0, 0)
thread = struct.pack(">5I", 5, 176, 1, 40, entry).ljust(176, b"\0")
header = struct.pack(">7I", 0xfeedface, 18, 0, 2, 2, len(seg+thread), 1)
Path(sys.argv[2]).write_bytes((header+seg+thread).ljust(4096, b"\0")+code.ljust(4096, b"\0"))
