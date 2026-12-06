	.syntax unified
	.arm
	.globl	max
	.type	max,%function
max:
	push	{r4, lr}
	cmp	r0, r1
	bge	1f
	mov	r0, r1
1:
	cbz	r0, .Lzero
	pop	{r4, pc}
.Lzero:
	bl	abort
