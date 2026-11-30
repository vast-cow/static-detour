.text
.globl my_hook
.type my_hook,@function
my_hook:
#ifdef SEGMENT_OVERRIDE
    mov %fs:detour_original@GOTPCREL(%rip), %rax
#else
    mov detour_original@GOTPCREL+8(%rip), %rax
#endif
    ret
.size my_hook, .-my_hook
.section .note.GNU-stack,"",@progbits
