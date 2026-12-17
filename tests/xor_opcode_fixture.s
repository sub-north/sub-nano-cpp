.text
.globl xor_reverse32
xor_reverse32:
    xorl %edx,%r8d
    movl %r8d,%eax
    retq
.globl xor_reverse64
xor_reverse64:
    xorq %r8,%r9
    movq %r9,%rax
    retq
.globl xor_zero_condition
xor_zero_condition:
    movl %ecx,%eax
    xorl %edx,%eax
    cmovel %r8d,%eax
    retq
.globl xor_refuse_mem
xor_refuse_mem:
    xorl %edx,(%rcx)
    retq
.globl xor_refuse_short
xor_refuse_short:
    movl %ecx,%eax
    xorw %dx,%ax
    retq
