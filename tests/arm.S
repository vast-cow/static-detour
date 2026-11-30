.text
.macro function name
.globl \name
.type \name, %function
\name:
.endm
.macro finish name
.size \name, .-\name
.endm

function target_rip
    hint #34  // BTI c
    adr x1, fixture_data
    ldr w1, [x1]
.Lfinish:
    add w0, w0, w1
    adrp x2, effects
    add x2, x2, :lo12:effects
    ldr w3, [x2]
    add w3, w3, #1
    str w3, [x2]
    ret
finish target_rip

function target_adrp
    adrp x1, fixture_data
    ldr w1, [x1, :lo12:fixture_data]
    b .Lfinish
finish target_adrp

function target_literal
    ldr w1, fixture_data
    b .Lfinish
finish target_literal

function target_branch
    b target_rip
finish target_branch

function target_cond
    cbz w0, 1f
    b target_rip
1:  mov w1, #29
    b .Lfinish
finish target_cond

function target_tbz
    tbz w0, #0, 1f
    b target_rip
1:  mov w1, #39
    b .Lfinish
finish target_tbz

function target_unwind
    .cfi_startproc
    mov w0, #1
    ret
    .cfi_endproc
finish target_unwind

function target_unwind_tail
    .cfi_startproc
    ret
    .cfi_endproc
finish target_unwind_tail

.section .note.GNU-stack,"",%progbits
