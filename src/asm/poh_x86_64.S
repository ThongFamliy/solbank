/*
 * Proof-of-History hash chain, hand-written x86-64 assembly (System V ABI).
 *
 *   void sb_poh_hash_n_x64(uint8_t hash[32], uint64_t n);   // hash = sha256(hash), n times
 *
 * A 32-byte message always fits in one pre-padded 64-byte block, so each step is a single
 * compression with a fresh IV; the big-endian digest is written straight back into the block.
 */
    .intel_syntax noprefix
    .section .rodata
    .align 32
SHA256_IV:
    .long 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19

    .text
    .globl  sb_poh_hash_n_x64
    .type   sb_poh_hash_n_x64, @function
sb_poh_hash_n_x64:
    push    rbx
    push    r12
    push    r13
    sub     rsp, 112                        /* block[64] @rsp, state[32] @rsp+64 */
    mov     rbx, rdi
    mov     r12, rsi

    movdqu  xmm0, [rdi]
    movdqu  xmm1, [rdi + 16]
    movdqu  [rsp], xmm0
    movdqu  [rsp + 16], xmm1
    mov     qword ptr [rsp + 32], 0x80      /* padding byte 0x80 */
    mov     qword ptr [rsp + 40], 0
    mov     qword ptr [rsp + 48], 0
    mov     rax, 0x0001000000000000         /* length = 256 bits, big-endian */
    mov     [rsp + 56], rax

    test    r12, r12
    jz      .Ldone
    lea     r13, [rip + SHA256_IV]
.Lloop:
    movdqu  xmm0, [r13]
    movdqu  xmm1, [r13 + 16]
    movdqu  [rsp + 64], xmm0
    movdqu  [rsp + 80], xmm1
    lea     rdi, [rsp + 64]
    mov     rsi, rsp
    mov     edx, 1
    call    sb_sha256_compress_x64
    .irp i, 0,1,2,3,4,5,6,7
    mov     eax, [rsp + 64 + \i*4]
    bswap   eax
    mov     [rsp + \i*4], eax
    .endr
    dec     r12
    jnz     .Lloop

.Ldone:
    movdqu  xmm0, [rsp]
    movdqu  xmm1, [rsp + 16]
    movdqu  [rbx], xmm0
    movdqu  [rbx + 16], xmm1
    add     rsp, 112
    pop     r13
    pop     r12
    pop     rbx
    ret
    .size   sb_poh_hash_n_x64, .-sb_poh_hash_n_x64

    .section .note.GNU-stack, "", @progbits
