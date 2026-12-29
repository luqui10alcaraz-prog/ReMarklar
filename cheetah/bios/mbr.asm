 ; Private images only. The first primary partition is Darwin boot (0xAB).
bits 16
org 0x7c00
    jmp 0:start
start:
    cli
    xor ax, ax
    mov ss, ax
    mov sp, 0x7c00
    mov ds, ax
    mov es, ax
    sti
    cld
    mov [drive], dl
    mov si, msg_start
    call log
    cmp byte [0x7c00+446+4], 0xab
    jne bad
    mov dl, [drive]
    mov bx, 0x55aa
    mov ah, 0x41
    int 0x13
    jc bad
    cmp bx, 0xaa55
    jne bad
    test cx, 1
    jz bad
    mov si, msg_edd
    call log
    mov eax, [0x7c00+446+8]
    mov [dap+8], eax
    mov si, dap
    mov dl, [drive]
    mov ah, 0x42
    int 0x13
    jc bad
    cmp word [0x8002], 'TL'
    jne bad
    mov si, msg_boot2
    call log
    mov dl, [drive]
    jmp 0:0x8000
bad:
    mov ax, 0x0e45
    mov bx, 7
    int 0x10
    cli
    hlt
    jmp bad
drive db 0
align 4
dap db 16,0
    dw 16, 0x8000, 0
    dq 0
msg_start db 'TenLives MBR: start',0
msg_edd db 'TenLives MBR: EDD OK',0
msg_boot2 db 'TenLives MBR: boot2 loaded',0
log:
    lodsb
    test al, al
    jz .done
    out 0xe9, al
    mov bx, 7
    mov ah, 0x0e
    int 0x10
    jmp log
.done:
    ret
times 446-($-$$) db 0
