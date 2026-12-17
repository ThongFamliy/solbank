/*
 * SHA-256 compression function, hand-written x86-64 assembly (System V ABI).
 *
 *   void sb_sha256_compress_x64(uint32_t state[8], const uint8_t *blocks, size_t nblocks);
 *
 * Registers: a..h = r8d..r15d, rsi = &K256, rdi = round index, eax/ebx/ecx/edx = scratch.
 * Stack: W[64] at [rsp], saved state ptr / data ptr / block count at [rsp+256..279].
 */
    .intel_syntax noprefix
    .section .rodata
    .align 64
K256:
    .long 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5
    .long 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174
    .long 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da
    .long 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967
    .long 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85
    .long 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070
    .long 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3
    .long 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2

    .text

/* One SHA-256 round. Afterwards the caller rotates the register names. */
.macro ROUND a, b, c, d, e, f, g, h, off
    mov     eax, \e
    ror     eax, 6
    mov     ebx, \e
    ror     ebx, 11
    xor     eax, ebx
    ror     ebx, 14                 /* 11 + 14 = 25 */
    xor     eax, ebx                /* eax = Sigma1(e) */
    mov     ecx, \f
    xor     ecx, \g
    and     ecx, \e
    xor     ecx, \g                 /* ecx = Ch(e,f,g) */
    add     eax, ecx
    add     eax, [rsp + rdi*4 + \off*4]     /* + W[t] */
    add     eax, [rsi + rdi*4 + \off*4]     /* + K[t] */
    add     \h, eax                 /* h = T1 */
    add     \d, \h                  /* d += T1 */
    mov     eax, \a
    ror     eax, 2
    mov     ebx, \a
    ror     ebx, 13
    xor     eax, ebx
    ror     ebx, 9                  /* 13 + 9 = 22 */
    xor     eax, ebx                /* eax = Sigma0(a) */
    mov     ebx, \a
    or      ebx, \b
    and     ebx, \c
    mov     ecx, \a
    and     ecx, \b
    or      ebx, ecx                /* ebx = Maj(a,b,c) */
    add     eax, ebx
    add     \h, eax                 /* h = T1 + T2 */
.endm

    .globl  sb_sha256_compress_x64
    .type   sb_sha256_compress_x64, @function
sb_sha256_compress_x64:
    test    rdx, rdx
    jz      .Lnothing
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 288
    mov     [rsp + 256], rdi
    mov     [rsp + 264], rsi
    mov     [rsp + 272], rdx

.Lblock:
    /* W[0..15] = big-endian words of the block */
    mov     rdx, [rsp + 264]
    .irp i, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    mov     eax, [rdx + \i*4]
    bswap   eax
    mov     [rsp + \i*4], eax
    .endr

    /* W[16..63] */
    mov     edi, 16
.Lschedule:
    mov     eax, [rsp + rdi*4 - 60]         /* W[t-15] */
    mov     ebx, eax
    ror     ebx, 7
    mov     ecx, eax
    ror     ecx, 18
    xor     ebx, ecx
    shr     eax, 3
    xor     ebx, eax                        /* sigma0 */
    mov     eax, [rsp + rdi*4 - 8]          /* W[t-2] */
    mov     ecx, eax
    ror     ecx, 17
    mov     edx, eax
    ror     edx, 19
    xor     ecx, edx
    shr     eax, 10
    xor     ecx, eax                        /* sigma1 */
    add     ebx, ecx
    add     ebx, [rsp + rdi*4 - 64]         /* W[t-16] */
    add     ebx, [rsp + rdi*4 - 28]         /* W[t-7]  */
    mov     [rsp + rdi*4], ebx
    inc     edi
    cmp     edi, 64
    jb      .Lschedule

    mov     rbp, [rsp + 256]
    mov     r8d,  [rbp + 0]
    mov     r9d,  [rbp + 4]
    mov     r10d, [rbp + 8]
    mov     r11d, [rbp + 12]
    mov     r12d, [rbp + 16]
    mov     r13d, [rbp + 20]
    mov     r14d, [rbp + 24]
    mov     r15d, [rbp + 28]
    lea     rsi, [rip + K256]
    xor     edi, edi

.Lrounds:
    ROUND   r8d,  r9d,  r10d, r11d, r12d, r13d, r14d, r15d, 0
    ROUND   r15d, r8d,  r9d,  r10d, r11d, r12d, r13d, r14d, 1
    ROUND   r14d, r15d, r8d,  r9d,  r10d, r11d, r12d, r13d, 2
    ROUND   r13d, r14d, r15d, r8d,  r9d,  r10d, r11d, r12d, 3
    ROUND   r12d, r13d, r14d, r15d, r8d,  r9d,  r10d, r11d, 4
    ROUND   r11d, r12d, r13d, r14d, r15d, r8d,  r9d,  r10d, 5
    ROUND   r10d, r11d, r12d, r13d, r14d, r15d, r8d,  r9d,  6
    ROUND   r9d,  r10d, r11d, r12d, r13d, r14d, r15d, r8d,  7
    add     edi, 8
    cmp     edi, 64
    jb      .Lrounds

    mov     rbp, [rsp + 256]
    add     [rbp + 0],  r8d
    add     [rbp + 4],  r9d
    add     [rbp + 8],  r10d
    add     [rbp + 12], r11d
    add     [rbp + 16], r12d
    add     [rbp + 20], r13d
    add     [rbp + 24], r14d
    add     [rbp + 28], r15d

    add     qword ptr [rsp + 264], 64
    dec     qword ptr [rsp + 272]
    jnz     .Lblock

    add     rsp, 288
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
.Lnothing:
    ret
    .size   sb_sha256_compress_x64, .-sb_sha256_compress_x64

    .section .note.GNU-stack, "", @progbits
