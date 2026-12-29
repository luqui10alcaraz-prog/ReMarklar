#!/usr/bin/env bash
# Separate Linux/WSL build. Never reuse the modern profile's objects.
set -euo pipefail
cd "$(dirname "$0")/../.."
B=build/c600
N=tools/recomp/native
mkdir -p "$B/rt" "$B/native" "$B/ppc"
# Keep this kit out of the system translator until every stage succeeds.
clang -O2 -DTL_PENTIUM3 -include "$N/mem.h" "$N"/{tx,link,prog,image,pef,gen,obj}.c \
    -pthread -lcrypto -o "$B/tx.new"
mkdir -p "$B/hints"
cp -R cheetah/hints/. "$B/hints/"
mapfile -d '' -t patches < <(find "$B/hints" -name '*.cpatch' -print0)
zsh -f "$N/mkrt.sh" "$PWD/$B/rt" --pentium3 "${patches[@]}"
echo "Pentium III: ${#patches[@]} C patches"
flags=(-target i386-apple-macos10.4 -march=pentium3 -mno-sse -mno-sse2 -mfpmath=387
       -DTL_PENTIUM3 -ffp-contract=off -O2 -fno-pic -static -fno-stack-protector
       -fno-asynchronous-unwind-tables -c)
clang "${flags[@]}" -ffreestanding -fomit-frame-pointer cheetah/bios/probe.c -o "$B/probe.o"
python3 -I tools/ld386.py --thread-flavor -1 -o "$B/probe" "$B/probe.o"
flags+=(-fno-builtin-printf -nostdlibinc -isystem runtime/i386/include -Iwebbridge -DCHEETAH -w)
clang "${flags[@]}" webbridge/wb_compat.c -o "$B/native/compat.o"
clang "${flags[@]}" runtime/i386/tinylibc.c -o "$B/native/tinylibc.o"
for src in cheetah/native/{dmesg,netstat,haltreboot}.c cheetah/remote/{swapfiles,fatput}.c cheetah/translate/translate.c; do
    name=$(basename "$src" .c)
    if [[ $name == translate ]]; then name=tenlives-translate; fi
    clang "${flags[@]}" -DBUILD_UNIX="$(date +%s)" "$src" -o "$B/native/$name.o"
    python3 -I tools/ld386.py --thread-flavor -1 -o "$B/native/$name" \
        "$B/rt/tiny_crt.o" "$B/native/$name.o" "$B/native/compat.o" "$B/native/tinylibc.o"
done
llvm-mc -triple=powerpc-unknown-linux -filetype=obj cheetah/bios/ppc-probe.s -o "$B/ppc/test.o"
llvm-objcopy -O binary -j .text "$B/ppc/test.o" "$B/ppc/code"
python3 cheetah/bios/ppc-probe.py "$B/ppc/code" "$B/ppc/guest"
(
    cd "$B/ppc"
    : > empty
    printf 'test\t.\t/guest\tbase\ttranslated\n' > jobs
    ../tx.new . empty --rt ../rt --libs libs.img --maps --batch jobs plans
)
mv "$B/tx.new" "$B/tx"
