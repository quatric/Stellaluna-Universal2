// void xl_native_generic(void *fn, const uint64_t *ints /*8*/, const double *dbls /*8*/,
//                        const uint64_t *stack, size_t nstack, uint64_t *out /*x0,x1,d0,d1*/)
// Calls a native function whose signature is unknown with integer arguments in
// x0-x7, floating point ones in d0-d7 and `nstack` words on the stack.
	.text
	.globl _xl_native_generic
	.p2align 2
_xl_native_generic:
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	stp x19, x20, [sp, #16]
	mov x19, x5
	mov x16, x0
	mov x9, x1
	mov x10, x2
	lsl x11, x4, #3
	add x11, x11, #15
	and x11, x11, #~15
	sub sp, sp, x11
	mov x12, #0
1:	cmp x12, x4
	b.ge 2f
	ldr x13, [x3, x12, lsl #3]
	str x13, [sp, x12, lsl #3]
	add x12, x12, #1
	b 1b
2:	ldp d0, d1, [x10]
	ldp d2, d3, [x10, #16]
	ldp d4, d5, [x10, #32]
	ldp d6, d7, [x10, #48]
	ldp x0, x1, [x9]
	ldp x2, x3, [x9, #16]
	ldp x4, x5, [x9, #32]
	ldp x6, x7, [x9, #48]
	blr x16
	stp x0, x1, [x19]
	stp d0, d1, [x19, #16]
	mov sp, x29
	ldp x19, x20, [sp, #16]
	ldp x29, x30, [sp], #48
	ret
