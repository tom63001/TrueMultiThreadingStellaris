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
    ; Stack on arrival from per-hook entry stub (after `push hook_id` + `jmp [rip+0]`):
    ;   [rsp + 00h] = hook_id (8 bytes)
    ;   [rsp + 08h] = orig_ret_addr (8 bytes)
    ;   [rsp + 10h..] = caller's shadow space + stack arguments (untouched!)
    ;   rsp % 16 == 0
    sub     rsp, 0C0h

    ; Save ALL volatile integer registers
    mov     qword ptr [rsp + 20h], rax
    mov     qword ptr [rsp + 28h], rcx
    mov     qword ptr [rsp + 30h], rdx
    mov     qword ptr [rsp + 38h], r8
    mov     qword ptr [rsp + 40h], r9
    mov     qword ptr [rsp + 48h], r10
    mov     qword ptr [rsp + 50h], r11

    ; Save ALL volatile XMM registers (16-byte aligned, movdqu safe even if caller misaligned)
    movdqu  xmmword ptr [rsp + 60h], xmm0
    movdqu  xmmword ptr [rsp + 70h], xmm1
    movdqu  xmmword ptr [rsp + 80h], xmm2
    movdqu  xmmword ptr [rsp + 90h], xmm3
    movdqu  xmmword ptr [rsp + 0A0h], xmm4
    movdqu  xmmword ptr [rsp + 0B0h], xmm5

    ; uintptr_t probe_on_enter(uint32_t hook_id, uintptr_t orig_ret_addr,
    ;                          uintptr_t orig_rcx, uintptr_t* ret_addr_slot)
    mov     ecx, dword ptr [rsp + 0C0h]
    mov     rdx, qword ptr [rsp + 0C8h]
    mov     r8,  qword ptr [rsp + 28h]
    lea     r9,  qword ptr [rsp + 0C8h]
    call    probe_on_enter

    ; Store trampoline_orig_fn into the hook_id slot so `ret` tail-transfers cleanly
    mov     qword ptr [rsp + 0C0h], rax

    ; Restore ALL volatile XMM & integer registers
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

    ; Pop trampoline_orig_fn -> RIP; leaves [rsp] = probe_exit_thunk (or orig_ret_addr)
    ; and rsp = exact original entry RSP!
    ret
probe_enter_thunk ENDP

ALIGN 16
probe_exit_thunk PROC
    ; Stack on arrival from hooked function's `ret`:
    ;   rsp == S (S % 16 == 0, equal to entry_rsp + 8)
    ;   Return values in rax, rdx, xmm0, xmm1
    sub     rsp, 60h

    ; Frame layout:
    ;   [rsp + 00h..1Fh] = shadow space
    ;   [rsp + 20h] = rax
    ;   [rsp + 28h] = rdx
    ;   [rsp + 30h] = xmm0
    ;   [rsp + 40h] = xmm1
    ;   [rsp + 50h] = pad
    ;   [rsp + 58h] = orig_ret_addr slot (= S - 8 == entry_rsp)
    mov     qword ptr [rsp + 20h], rax
    mov     qword ptr [rsp + 28h], rdx
    movdqu  xmmword ptr [rsp + 30h], xmm0
    movdqu  xmmword ptr [rsp + 40h], xmm1

    ; uintptr_t probe_on_exit(uintptr_t entry_rsp)
    lea     rcx, qword ptr [rsp + 58h]
    call    probe_on_exit

    ; Place original return address into [rsp + 58h]
    mov     qword ptr [rsp + 58h], rax

    ; Restore return registers
    movdqu  xmm1, xmmword ptr [rsp + 40h]
    movdqu  xmm0, xmmword ptr [rsp + 30h]
    mov     rdx, qword ptr [rsp + 28h]
    mov     rax, qword ptr [rsp + 20h]

    add     rsp, 58h
    ; Now rsp == S - 8, [rsp] == orig_ret_addr; `ret` returns cleanly to caller with rsp == S
    ret
probe_exit_thunk ENDP

END
