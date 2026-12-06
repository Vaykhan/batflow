; count down and print
global _start
section .data
msg db "tick", 10
len equ $ - msg
section .text
_start:
    mov rbx, 5
.loop:
    mov eax, 1          ; write
    mov edi, 1
    lea rsi, [rel msg]
    mov edx, len
    syscall
    dec rbx
    jnz .loop
    test rax, rax
    js .fail
    xor edi, edi
    jmp .exit
.fail:
    mov edi, 1
.exit:
    mov eax, 60
    syscall
