# Freestanding PPC Darwin 1. A successful sc skips the next instruction.
# This is assembled as big-endian .text at 0x101000. No imported symbols.
.text
begin:
    lis 14, 0x10
    ori 14, 14, 0x1000
    li 0, 5
    addi 3, 14, console-begin
    li 4, 2
    li 5, 0
    sc
    b stop
    mr 15, 3
    li 0, 4
    addi 4, 14, hello-begin
    li 5, hello_end-hello
    sc
    b stop
    # PPC doubles, single rounding, indexed stores, conversion and dcbz.
    stwu 1, -512(1)
    lfd 1, nine-begin(14)
    fsqrt 2, 1
    fmul 3, 2, 2
    fcmpu 0, 3, 1
    bne fail
    fadd 3, 1, 2
    fmadd 4, 2, 2, 2
    fcmpu 0, 3, 4
    bne fail
    addi 16, 1, 256
    li 17, 0
    stfdx 4, 16, 17
    lwz 18, 0(16)
    lis 19, 0x4028
    cmpw 18, 19
    bne fail
    dcbz 16, 17
    lwz 18, 0(16)
    cmpwi 18, 0
    bne fail
    fdivs 5, 4, 1
    fctiwz 6, 5
    stfiwx 6, 16, 17
    lwz 18, 0(16)
    cmpwi 18, 1
    bne fail
    # Exercise all four FPSCR rounding modes. 1.5 rounds to 2,1,2,1.
    lfd 7, half-begin(14)
    li 20, 0
round:
    mtfsfi 7, 0
    cmpwi 20, 0
    beq convert
    mtfsfi 7, 1
    cmpwi 20, 1
    beq convert
    mtfsfi 7, 2
    cmpwi 20, 2
    beq convert
    mtfsfi 7, 3
convert:
    fctiw 6, 7
    stfiwx 6, 16, 17
    lwz 18, 0(16)
    andi. 19, 20, 1
    subfic 19, 19, 2
    cmpw 18, 19
    bne fail
    addi 20, 20, 1
    cmpwi 20, 4
    blt round
    mtfsfi 7, 0
    # Fused cancellation: (1+2^-27)*(1-2^-27)-1 = -2^-54.
    lfd 7, above-begin(14)
    lfd 8, below-begin(14)
    lfd 9, one-begin(14)
    fmsub 10, 7, 8, 9
    lfd 11, expected-begin(14)
    fcmpu 0, 10, 11
    bne fail
    # Verify that HW_PHYSMEM no longer returns a fixed GiB.
    li 0, 202
    addi 3, 14, mib-begin
    li 4, 2
    addi 5, 16, 8
    addi 6, 16, 12
    li 7, 0
    li 8, 0
    stw 4, 8(16)
    li 9, 4
    stw 9, 12(16)
    sc
    b fail
    lwz 18, 8(16)
    lis 19, 0x2000
    cmplw 18, 19
    bgt fail
    lis 19, 0x0400
    cmplw 18, 19
    blt fail
    addi 4, 14, success-begin
    li 5, success_end-success
    b print
fail:
    addi 4, 14, error-begin
    li 5, error_end-error
print:
    mr 3, 15
    li 0, 4
    sc
    b stop
stop:
    li 0, 93
    li 3, 0
    li 4, 0
    li 5, 0
    li 6, 0
    li 7, 0
    sc
    b stop
    b stop
    .balign 8
nine: .double 9.0
half: .double 1.5
above: .quad 0x3ff0000002000000
below: .quad 0x3feffffffc000000
one: .double 1.0
expected: .quad 0xbc90000000000000
mib: .long 6, 5
console: .asciz "/dev/console"
hello: .ascii "C600: translated PPC running\n"
hello_end:
success: .ascii "C600: PPC FP and dcbz PASS\n"
success_end:
error: .ascii "C600: PPC FAIL\n"
error_end:
