; trampoline.asm - Universal Windows x64 ABI-safe timing hook thunks
; Zero stack displacement for arbitrary stack arguments (>=5th arg, varargs, XMM args).
; Preserves ALL volatile argument regs on entry (rax,rcx,rdx,r8,r9,r10,r11,xmm0..xmm5)
; and ALL return regs on exit (rax,rdx,xmm0,xmm1).

EXTERN probe_on_enter:PROC
EXTERN probe_on_exit:PROC

PUBLIC probe_enter_thunk
PUBLIC probe_exit_thunk

.code

ALIGN 16
probe_enter_thunk PROC
    sub     rsp, 0C0h

    mov     qword ptr [rsp + 20h], rax
    mov     qword ptr [rsp + 28h], rcx
    mov     qword ptr [rsp + 30h], rdx
    mov     qword ptr [rsp + 38h], r8
    mov     qword ptr [rsp + 40h], r9
    mov     qword ptr [rsp + 48h], r10
    mov     qword ptr [rsp + 50h], r11

    movdqu  xmmword ptr [rsp + 60h], xmm0
    movdqu  xmmword ptr [rsp + 70h], xmm1
    movdqu  xmmword ptr [rsp + 80h], xmm2
    movdqu  xmmword ptr [rsp + 90h], xmm3
    movdqu  xmmword ptr [rsp + 0A0h], xmm4
    movdqu  xmmword ptr [rsp + 0B0h], xmm5

    mov     ecx, dword ptr [rsp + 0C0h]
    mov     rdx, qword ptr [rsp + 0C8h]
    mov     r8,  qword ptr [rsp + 28h]
    lea     r9,  qword ptr [rsp + 0C8h]
    call    probe_on_enter

    mov     qword ptr [rsp + 0C0h], rax

    movdqu  xmm5, xmmword ptr [rsp + 0B0h]
    movdqu  xmm4, xmmword ptr [rsp + 0A0h]
    movdqu  xmm3, xmmword ptr [rsp + 90h]
    movdqu  xmm2, xmmword ptr [rsp + 80h]
    movdqu  xmm1, xmmword ptr [rsp + 70h]
    movdqu  xmm0, xmmword ptr [rsp + 60h]

    mov     r11, qword ptr [rsp + 50h]
    mov     r10, qword ptr [rsp + 48h]
    mov     r9,  qword ptr [rsp + 40h]
    mov     r8,  qword ptr [rsp + 38h]
    mov     rdx, qword ptr [rsp + 30h]
    mov     rcx, qword ptr [rsp + 28h]
    mov     rax, qword ptr [rsp + 20h]

    add     rsp, 0C0h
    ret
probe_enter_thunk ENDP

ALIGN 16
probe_exit_thunk PROC
    sub     rsp, 60h

    mov     qword ptr [rsp + 20h], rax
    mov     qword ptr [rsp + 28h], rdx
    movdqu  xmmword ptr [rsp + 30h], xmm0
    movdqu  xmmword ptr [rsp + 40h], xmm1

    lea     rcx, qword ptr [rsp + 58h]
    call    probe_on_exit

    mov     qword ptr [rsp + 58h], rax

    movdqu  xmm1, xmmword ptr [rsp + 40h]
    movdqu  xmm0, xmmword ptr [rsp + 30h]
    mov     rdx, qword ptr [rsp + 28h]
    mov     rax, qword ptr [rsp + 20h]

    add     rsp, 58h
    ret
probe_exit_thunk ENDP

END
