# C600 · 28 de diciembre de 2026

Primer arranque comprobado en WSL, QEMU 8.2.2 TCG, pc, un Pentium III, SeaBIOS, VGA estándar y PIIX3. Sin CD de Apple. Kernel Darwin 1.3.2 ensamblado localmente por kernel_parts.py a partir del kit TenLives v1.0. SHA-1 de referencia a9ef7f10b4d628866e959ed80dfdc7bd03c29c3d. No se recompiló XNU desde C.

## Pruebas

- MBR y boot2 de creación propia, con el contrato de Darwin boot-80.1. Primer volumen 0xAB con kernel aplanado y segundo volumen HFS+ 0xAF. Pantalla VBE 800×600×32. EIP 0x16e4f0, KERNBOOTSTRUCT 0x11000. No hay lector FAT, menú ni actualización posterior a la instalación.
- 256 MiB sin APIC. AppleATAPIIX en UDMA/33, raíz disk0s2, devfs y sustituto i386 de /sbin/mach_init. CPUID confirmó MMX/FXSR/SSE y ausencia de SSE2, SSE3 y LM. select despertó tras el timeout. Escritura de 66049 bytes, fsync y remonte de solo lectura. fsck.hfsplus -fn posterior correcto. Segundo arranque a 128 MiB con APIC por defecto, lectura persistente verificada byte por byte. El log de estas dos pruebas fue reutilizado, se preservó la imagen con el archivo.
- 256 MiB sin APIC. Prueba PPC traducida con tx, el runtime i386 y RT_NO_XLAT. Pasaron FP, redondeo, cancelación, dcbz y rango de memoria. El programa usa syscalls sin dylibs. No hay entorno gráfico. El registro inicial de ticks en cero fue anterior al arranque del PIC. Se observó además una interrupción ATA espuria y el aviso de modelo de CPU desconocido. Con el CD virtual por defecto hubo errores DMA, queda por aislar ATAPI.
- Control moderno con QEMU x86_64, OVMF, CPU max, 1024 MiB, EFI original y traductor sin TL_PENTIUM3. Misma prueba PPC con límite de memoria ajustado a 1 GiB. Pasó. No se probó un Mac físico.
- bash cheetah/bios/build.sh compiló tx, seis objetos del runtime, 18 parches y seis auxiliares. Hay dos avisos de formato %llu en tx.c sobre Linux. El script kernel.py automatiza la descarga y unión manual ya probada, aún no se ensayó el wrapper completo.

## Reproducción desde la raíz en Linux o WSL

Requiere Python 3, NASM, clang y LLVM 19 con nombres sin sufijo en PATH, zsh, headers de OpenSSL, hfsprogs y QEMU. Para no alterar el dpkg interrumpido del host, los paquetes necesarios se extrajeron en /tmp/tl-c600 de WSL. No son una instalación permanente.

```bash
export T=/tmp/tl-c600
export PATH="$T/bin:$T/usr/lib/llvm-19/bin:$T/usr/bin:$T/sbin:$PATH"
export LD_LIBRARY_PATH="$T/usr/lib/x86_64-linux-gnu:$T/usr/lib/llvm-19/lib"
B=build/c600
python3 cheetah/bios/kernel.py
bash cheetah/bios/build.sh
D=$(mktemp -d)
python3 cheetah/bios/testroot.py "$D/root.hfs" "$B/ppc/translated"
python3 cheetah/bios/image.py "$B/mach_kernel" "$D/test.img" --root "$D/root.hfs"
qemu-system-i386 -machine pc,accel=tcg -cpu pentium3,-apic -m 256 -smp 1 -nodefaults -nic none -vga std -display none -monitor none -serial stdio -debugcon file:"$D/boot.log" -no-reboot -drive file="$D/test.img",format=raw,if=ide,index=0,snapshot=on
```

Para la prueba persistente usar otra carpeta temporal, sustituir ppc/translated por probe y snapshot=on por cache=writethrough solo en la imagen privada recién creada. Esperar el remonte antes de salir. El segundo arranque lee /probe.bin. El programa espera indefinidamente después de informar el resultado. No usar estas imágenes en la Dell.

## Siguiente punto

Verificar la imagen 10.0.3 del usuario, extraer las dos raíces con sus metadatos, ensayar cheetah/translate.py --pentium3 y la carga compartida de libs.img. El perfil escribe en build/c600 para separar los binarios modernos. Faltan el sistema completo, instalador BIOS, pruebas de CPU y RAM ampliadas, ATAPI, periféricos, video ATI y hardware real. El generador testroot.py es solo para la prueba mínima.
