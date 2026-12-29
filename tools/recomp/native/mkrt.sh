#!/bin/zsh
# mkrt.sh OUT [BASE.cpatch ...]: what is still compiled: the runtime (once for all programs) and our patches of Apple's programs (BASE.patch.o).
# All of it is our own code, so it can be made with the kit and come with TenLives: no compiler is needed on the user's Mac for the translation.
set -e
ROOT=${0:A:h:h:h:h}; O=$1; shift; mkdir -p $O; R=$ROOT/runtime
F=(-DGUEST_DARWIN1 -DDARWIN1_KERNEL -DMACH_PASSTHRU -DRT_THREADS -target i386-apple-macos10.4 -c -O1 -fno-pic -static -msse3 -mfpmath=sse -fno-stack-protector -fno-asynchronous-unwind-tables -fno-exceptions
   -fno-math-errno -fwrapv -fno-strict-aliasing -w -nostdlibinc -isystem $R/i386/include -I$R -DRT_IDENTITY -DTINYLIBC '-DCOMMPAGE_EA(a)=((a)-0xFFFF8000u+0x8DFF8000u)' '-DCHEETAH_FS=""')
if [[ $1 == --pentium3 ]]; then
  shift
  F=(${F:#-msse3})
  F=(${F:#-mfpmath=sse} -march=pentium3 -mno-sse -mno-sse2 -mfpmath=387
     -ffp-contract=off -DTL_PENTIUM3 -DRT_NO_XLAT)
fi
T=('-DIMAGE_HEADER="shared/image_tx.h"' -DGUEST_PATH=rt_prog.path -include $R/shared/image_tx.h)
clang $F $T $R/rt_core.c -o $O/rt_core.o & p=($!); clang $F $T $R/i386/rt_host_i386.c -o $O/rt_host_i386.o & p+=($!)
for f in bridge_posix mach_darwin1; do clang $F $R/$f.c -o $O/$f.o & p+=($!); done; clang $F $R/i386/tinylibc.c -o $O/tinylibc.o & p+=($!)
clang -target i386-apple-macos10.4 -c $R/i386/tiny_crt_darwin1.s -o $O/tiny_crt.o & p+=($!)
for x in $p; do wait $x; done
for c in "$@"; do		# int P_<address>(void) for every statement; 1: go on elsewhere, or leave the function (prog.c w_patch, gen.c)
  { print '#include "rt.h"\n#undef RETURN\n#define RETURN() do { C.ret = C.lr; return 1; } while (0)'
    sed -E -n -e '/^[[:space:]]*(#|$)/d' -e 's/goto L_[0-9a-f]{8};/return 1;/g' -e 's/^[[:space:]]*(0x)?([0-9a-fA-F]+)[[:space:]]+(.*)$/\2 \3/p' $c | while read -r a s; do print -r -- "int P_$(printf %08x $((16#$a)))(void) { $s"; print "return 0; }"; done } > ${c%.cpatch}.patch.c
  clang $F $T ${c%.cpatch}.patch.c -o ${c%.cpatch}.patch.o; done
