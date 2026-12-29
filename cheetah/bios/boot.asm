; NASM flat boot2 for TenLives. Darwin boot-80.1's i386/libsaio/asm.s
; startprog ABI: 28h code, 20h data, flat physical addresses, PG=0.
bits 16
org 0x8000
    jmp short start
    db 'TL'
start:
    cld
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov [drive], dl
%ifdef ACER_MENU
%include "acer/menu.inc"
%endif
    mov si, msg_b2start
    call log
    mov eax, [0x7c00+446+8]
    add eax, 16
    mov [dap+8], eax
    mov si, hello
    call log
    int 0x12
    cmp ax, 256
    jb error
    mov [lowmem], ax
    mov si, msg_mem
    call log
    ; Find usable RAM starting at 1 MiB. Stop at the first hole.
    xor ebx, ebx
    mov di, 0x5000
.next:
    mov eax, 0xe820
    mov edx, 0x534d4150
    mov ecx, 20
    int 0x15
    jc .end
    cmp eax, 0x534d4150
    jne error
    cmp ecx, 20
    jb error
    cmp dword [di+4], 0
    jne .skip
    mov eax, [di]
    cmp dword [di+16], 1
    jne .reserved
    cmp eax, [top]
    ja .skip
    add eax, [di+8]
    jc .skip
    cmp eax, [top]
    jbe .skip
    mov [top], eax
    jmp .skip
.reserved:
    cmp eax, 0x100000
    jb .skip
    cmp eax, [limit]
    jae .skip
    mov [limit], eax
.skip:
    test ebx, ebx
    jnz .next
.end:
    mov eax, [limit]
    cmp eax, [top]
    jae .check
    mov [top], eax
.check:
    cmp dword [top], KEND+0x100000
    jb error
    mov si, msg_ram
    call log
    mov ax, 0x2401
    int 0x15
    call check_a20
    jnz .enabled
    in al, 0x92
    and al, 0xfe
    or al, 2
    out 0x92, al
    call check_a20
    jz error
.enabled:
    mov si, msg_a20
    call log
    ; Enumerate direct-colour VBE modes. Keep 4F00 data at 5000h,
    ; 4F01 data at 5200h. Do not assume a specific VBE mode number.
    mov di, 0x5000
    mov dword [di], 'VBE2'
    mov ax, 0x4f00
    int 0x10
    cmp ax, 0x4f
    jne error
    lfs si, [0x500e]
    mov bp, 512
.mode:
    dec bp
    jz error
    mov cx, [fs:si]
    add si, 2
    cmp cx, -1
    je error
    mov [mode], cx
    push fs
    push si
    push bp
    mov di, 0x5200
    mov ax, 0x4f01
    int 0x10
    pop bp
    pop si
    pop fs
    mov di, 0x5200
    cmp ax, 0x4f
    jne .mode
    mov ax, [di]
    and ax, 0x91
    cmp ax, 0x91
    jne .mode
    cmp word [di+18], WIDTH
    jne .mode
    cmp word [di+20], HEIGHT
    jne .mode
    cmp byte [di+25], 32
    jne .mode
    cmp byte [di+27], 6
    jne .mode
    cmp dword [di+40], 0
    je .mode
    mov bx, 16
    mov dx, 31
    cmp word [0x5004], 0x300
    jb .pitch
    mov bx, 50
    mov dx, 54
.pitch:
    mov ax, [di+bx]
    cmp ax, WIDTH*4
    jb .mode
    mov [pitch], ax
    mov bx, dx
    cmp dword [di+bx], 0x08081008
    jne .mode
    cmp word [di+bx+4], 8
    jne .mode
    mov bx, [mode]
    or bx, 0x4000
    mov ax, 0x4f02
    int 0x10
    cmp ax, 0x4f
    jne error
    mov si, vbe
    call log
    mov si, msg_vbe
    call log
read_block:
    mov byte [tries], 3
.retry:
    mov word [dap+2], 64
    mov dl, [drive]
    mov si, dap
    mov ah, 0x42
    int 0x13
    jnc .ok
    dec byte [tries]
    jz error
    xor ax, ax
    mov dl, [drive]
    int 0x13
    jmp .retry
.ok:
    mov al, '.'
    out 0xe9, al
    cli
    lgdt [gdtr]
    mov eax, cr0
    or al, 1
    mov cr0, eax
    jmp 0x28:copy
bits 32
copy:
    mov ax, 0x20
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov esp, 0x7c00
    cld
    mov esi, 0x30000
    mov edi, [dest]
    mov ecx, 8192
    rep movsd
    mov [dest], edi
    add dword [dap+8], 64
    cmp edi, KEND
    jb back
    mov fs, ax
    mov gs, ax
    ; KERNBOOTSTRUCT + clear stale TenLives side channels through 20FFFh.
    mov edi, 0x11000
    xor eax, eax
    mov ecx, 16384
    rep stosd
%ifdef ROOT_A
    mov dword [0x20fa0], 0x544f4f52
    mov dword [0x20fa4], ROOT_A
    mov dword [0x20fa8], ROOT_C
%ifdef EXTERNAL_IDE_ROOT
    mov dword [0x20fac], 3   ; mark valid and root on internal disk
%else
    mov dword [0x20fac], 2
%endif
%endif
    mov ebp, 0x11000
    mov word [ebp], 1
    mov esi, args
    lea edi, [ebp+2]
    mov ecx, args_end-args
    rep movsb
%ifdef BIOS_SHADOW
    ; IOBootFramebuffer::getApertureRange uses two page-rounded buffers,
    ; each pitch*height+128. Keep them entirely above the RAM visible to XNU.
    ; image_usb.py reserves the last eight ASCII digits of the argument.
    movzx ecx, word [pitch]
    imul ecx, HEIGHT
    add ecx, 128+4095
    and ecx, -4096
    cmp ecx, 16*1024*1024
    ja .no_shadow
    add ecx, ecx
    mov eax, [top]
    sub eax, ecx
    jc .no_shadow
    and eax, -0x100000
    cmp eax, 96*1024*1024
    jb .no_shadow
    mov [top], eax
    sub edi, 8
    mov ecx, 8
.hex_digit:
    rol eax, 4
    mov edx, eax
    and dl, 15
    cmp dl, 10
    jb .decimal_digit
    add dl, 'a'-'0'-10
.decimal_digit:
    add dl, '0'
    mov [edi], dl
    inc edi
    loop .hex_digit
.no_shadow:
%endif
    mov dword [ebp+164], 0xa7a7a7a7
    movzx eax, word [lowmem]
    mov [ebp+176], eax
    mov eax, [top]
    sub eax, 0x100000
    shr eax, 10
    mov [ebp+180], eax
    mov dword [ebp+332], 1
    lea eax, [ebp+9468]
    mov [ebp+344], eax
    mov dword [ebp+348], 0x100000
    mov dword [ebp+352], KEND-0x100000
    mov eax, [0x5228]
    mov [ebp+8408], eax
%ifdef EXTERNAL_IDE_ROOT
    ; VBE remains active. Use text until WindowServer releases the console.
    mov dword [ebp+8412], 0
%else
    mov dword [ebp+8412], 1
%endif
    movzx eax, word [pitch]
    mov [ebp+8416], eax
    mov dword [ebp+8420], WIDTH
    mov dword [ebp+8424], HEIGHT
    mov dword [ebp+8428], 32
    mov dword [ebp+8432], 0x1002ff01
    mov al, 0xff
    out 0x21, al
    out 0xa1, al
    mov esi, msg_kbs
.pm_log:
    lodsb
    test al, al
    jz .pm_done
    out 0xe9, al
    jmp .pm_log
.pm_done:
    mov al, 'K'
    out 0xe9, al
    xor eax, eax
    mov ebx, ENTRY
    jmp ebx
back:
    jmp 0x08:pm16
bits 16
pm16:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax
    mov eax, cr0
    and al, 0xfe
    mov cr0, eax
    jmp 0:rm
rm:
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    sti
    jmp read_block

check_a20:
    push es
    mov ax, 0xffff
    mov es, ax
    mov al, [0x500]
    mov ah, [es:0x510]
    mov byte [0x500], 0
    mov byte [es:0x510], 1
    cmp byte [0x500], 1
    mov [es:0x510], ah
    mov [0x500], al
    pop es
    ret
error:
    mov si, failed
    call log
    cli
.stop:
    hlt
    jmp .stop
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
align 8
gdt:
    dq 0, 0x00009a000000ffff, 0x000092000000ffff, 0
    dq 0x00cf92000000ffff, 0x00cf9a000000ffff
gdtr dw $-gdt-1
     dd gdt
align 4
dap db 16,0
    dw 64, 0, 0x3000
    dq 0
top dd 0x100000
limit dd 0x20000000
dest dd 0x100000
drive db 0
tries db 0
lowmem dw 0
mode dw 0
pitch dw 0
hello db 'TenLives BIOS EDD ',0
vbe db 'VBE32 ',0
failed db 'boot2 failed',0
msg_b2start db 'TenLives boot2: start',0
msg_mem db 'TenLives boot2: memory',0
msg_ram db 'TenLives boot2: RAM OK',0
msg_a20 db 'TenLives boot2: A20 on',0
msg_vbe db 'TenLives boot2: VBE set',0
msg_readok db 'TenLives boot2: kernel read',0
msg_kbs db 'TenLives boot2: KERNBOOTSTRUCT',0
args: incbin "args.bin"
args_end:
times 8192-($-$$) db 0
