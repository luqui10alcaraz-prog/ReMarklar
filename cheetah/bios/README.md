# Legacy BIOS support

The shared PowerPC translator and i386 runtime live in their upstream directories. The Pentium III build is opt-in and writes to build/c600. The EFI build uses its existing entry points.

- boot.asm, mbr.asm and image_usb.py provide the common BIOS image path.
- pcmedia.py, pcscan.sh and pc-lab.sh provide the installer and virtual disk workflow.
- acer/ contains the TravelMate USB menu, deployment tools and image checks.
- ich4_piix.py implements the optional TravelMate boot profile for the pinned TenLives 1.0 kernel. It selects the primary IDE channel and currently disables the newer USB drivers during XNU startup.

Start with PROGRESS.md for the WSL or Linux build prerequisites. Use an original Mac OS X 10.0.3 disc image supplied locally for installer builds. Keep disc images, translated system files and generated images outside Git. Test new PC profiles with disposable QEMU images before deploying to hardware.

The v4 Acer text installer overwrites the selected disk. The separate IDE boot image uses an existing v4 installation. The graphical installer can discover and select compatible volumes, and full installation with BIOS setup remains pending.
