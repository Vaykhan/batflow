	.text
	.globl	pick
	.type	pick, @function
pick:
	cmpl	$2, %edi
	ja	.L2
	leaq	.L4(%rip), %rdx
	movslq	(%rdx,%rdi,4), %rax
	addq	%rdx, %rax
	jmp	*%rax
	.section	.rodata
	.align 4
.L4:
	.long	.L6-.L4
	.long	.L5-.L4
	.long	.L3-.L4
	.text
.L6:
	movl	$10, %eax
	ret
.L5:
	movl	$20, %eax
	ret
.L3:
	movl	$30, %eax
	ret
.L2:
	subq	$8, %rsp
	call	abort@PLT
