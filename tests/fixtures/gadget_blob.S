.intel_syntax noprefix
.section .text
.global _start
_start:
    nop
g_pop_rdi:
    pop rdi
    ret
g_pop_rsi_r15:
    pop rsi
    pop r15
    ret
g_pop_rdx:
    pop rdx
    ret
g_pop_rax:
    pop rax
    ret
g_pop_rcx:
    pop rcx
    ret
g_pop_rbp:
    pop rbp
    ret
g_leave_ret:
    leave
    ret
g_syscall_ret:
    syscall
    ret
g_write_mem:
    mov qword ptr [rdi], rsi
    ret
g_read_mem:
    mov rax, qword ptr [rdi]
    ret
g_ret_imm:
    ret 0x10
g_endbr_pop_rdi:
    endbr64
    pop rdi
    ret
g_stack_adjust:
    add rsp, 0x18
    ret
g_mov_rsp_rdx:
    mov rsp, rdx
    ret
g_xchg_rsp_rax:
    xchg rsp, rax
    ret
g_with_branch:
    cmp rdi, 1
    jne 1f
1:  ret
g_lea_rdi:
    lea rax, [rdi + 0x10]
    ret
