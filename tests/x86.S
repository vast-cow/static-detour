.text
.macro function name
.globl \name
.type \name, @function
\name:
.endm
.macro finish name
.size \name, .-\name
.endm

function target_rip
    endbr64
    mov fixture_data(%rip), %eax
.Lfinish:
    add %edi, %eax
    addl $1, effects(%rip)
    ret
finish target_rip

function target_branch
    jmp 1f
    nop
1:  nop
    nop
    jmp target_rip
finish target_branch

function target_cond
    test %edi, %edi
    je 1f
    nop
    jmp target_rip
1:  mov $29, %eax
    jmp .Lfinish
finish target_cond

function target_call
    call .Lload
    jmp .Lfinish
.Lload:
    mov fixture_data(%rip), %eax
    ret
finish target_call

function target_loop
    mov %edi, %ecx
    loop 1f
    nop
    jmp target_rip
1:  mov $39, %eax
    jmp .Lfinish
finish target_loop

function target_middle
    mov $1, %eax
    ret
finish target_middle

function incoming_middle
    jmp target_middle+1
finish incoming_middle

function target_unwind
    .cfi_startproc
    mov $1, %eax
    ret
    .cfi_endproc
finish target_unwind

function target_unwind_tail
    .cfi_startproc
    ret
    .cfi_endproc
finish target_unwind_tail

.section .note.GNU-stack,"",@progbits
