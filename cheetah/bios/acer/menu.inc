    ; Called before VBE, with the MBR still at 7c00h. No disk writes.
    mov si, .prompt
    call log
.wait:
    xor ax, ax
    int 0x16
    cmp al, '1'
    je .darwin
    cmp al, '2'
    jne .wait
    ; Load SYSLINUX's VBR using the third MBR entry, with the chainloader ABI.
    xor ax, ax
    mov es, ax
    mov ds, ax
    mov si, 0x7c00+446+32
    cmp byte [si+4], 0x0c
    jne error
    mov di, 0x0600
    mov cx, 8
    cld
    rep movsw
    mov eax, [0x0608]
    mov [dap+8], eax
    mov word [dap+2], 1
    mov dword [dap+4], 0x7c00
    mov dl, [drive]
    mov si, dap
    mov ah, 0x42
    int 0x13
    jc error
    cmp word [0x7dfe], 0xaa55
    jne error
    mov dl, [drive]
    mov si, 0x0600
    jmp 0x0000:0x7c00
.prompt:
    db 13,10,'TenLives PC - TravelMate 250 - v4',13,10,13,10
    db '1  Mac OS X 10.0.3 - Disk Utility (diagnostico)',13,10
    db '2  Instalacion BIOS en IDE - borra el disco SOLO tras confirmar',13,10
    db 13,10,'Pulsa 1 o 2. No se inicia ninguna opcion automaticamente.',13,10,0
.darwin:
    xor ax, ax
    mov ds, ax
    mov es, ax
    cld
