	.text
	.globl	sum
	.type	sum,@function
sum:
	cmp	w1, #1
	b.lt	.LBB0_4
	mov	w8, w1
	mov	w0, wzr
.LBB0_2:
	ldr	w9, [x0], #4
	subs	x8, x8, #1
	bic	w9, w9, w9, asr #31
	add	w0, w9, w0
	b.ne	.LBB0_2
	ret
.LBB0_4:
	mov	w0, wzr
	ret
