	.text
	.globl	sum
	.type	sum, @function
sum:
	.cfi_startproc
	testl	%esi, %esi
	jle	.L4
	movslq	%esi, %rsi
	leaq	(%rdi,%rsi,4), %rcx
	xorl	%eax, %eax
.L3:
	movl	(%rdi), %edx
	testl	%edx, %edx
	js	.L2
	addl	%edx, %eax
.L2:
	addq	$4, %rdi
	cmpq	%rcx, %rdi
	jne	.L3
	ret
.L4:
	xorl	%eax, %eax
	ret
	.cfi_endproc
	.size	sum, .-sum
