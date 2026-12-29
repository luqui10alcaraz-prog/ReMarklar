"""TravelMate diagnostic, only for the boot-time copy of TenLives 1.0."""
import hashlib
import struct


def apply(kernel, flat):
    # The release kit contains the linked kernel. Offsets refer to its physical
    # mapping, not file offsets. No changes to the IDE, EFI or original kernel.
    if hashlib.sha256(kernel).hexdigest() != "5c585e66e2725d7d61a00d0d060dc451db0261fe5ee95ea1f548ea4cffd87a02":
        raise ValueError("unknown kernel for ICH4-M profile")

    def replace(addr, old, new):
        p = addr - 0x100000
        if len(old) != len(new) or flat[p:p+len(old)] != old:
            raise ValueError(f"unexpected kernel layout at {addr:#x}")
        flat[p:p+len(old)] = new

    # Replace the ICH2-M slot in this dedicated image. Both IDs are
    # in the same compiler comparison interval (244a8085, 70108085].
    # The v4 TravelMate HDD is primary master. Only match channel 0.
    # Skip the ATAPI secondary in both the laptop and the PIIX3 lab.
    replace(0x44e5d4, b"244a8086", b"24ca8086")
    replace(0x44e6aa, b"70108086", b"244a8086")
    for addr in (0x2da2d1, 0x2da397, 0x3056a3):  # verify, name, generic exclusion
        replace(addr, struct.pack("<I", 0x244a8086), struct.pack("<I", 0x24ca8086))
    replace(0x454686, b"ICH2-M", b"ICH4-M")
