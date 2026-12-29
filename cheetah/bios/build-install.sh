#!/usr/bin/env bash
# Run after the Pentium III build. Keep all guest code 32-bit and x87 only.
set -euo pipefail
cd "$(dirname "$0")/../.."
B=build/c600
clang -target i386-apple-macos10.4 -march=pentium3 -mno-sse -mno-sse2 -mfpmath=387 \
    -ffp-contract=off -O2 -c -DTL_PENTIUM3 -fno-pic -static -fno-stack-protector \
    -fno-asynchronous-unwind-tables -fno-builtin-printf -nostdlibinc -isystem runtime/i386/include \
    -Iwebbridge -DCHEETAH -DBUILD_UNIX="$(date +%s)" -w cheetah/release/tlinstall.c -o "$B/native/tlinstall.o"
python3 -I tools/ld386.py --thread-flavor -1 -o "$B/native/tlinstall" --entry start \
    "$B/rt/tiny_crt.o" "$B/native/tlinstall.o" "$B/native/compat.o" "$B/native/tinylibc.o"
