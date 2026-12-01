/*
 * AES-NI backend body, shared by HiAE_aesni.c ("AES-NI": AES-NI + AVX, VEX
 * encoding and the scheduled open kernel) and HiAE_aesni_sse.c
 * ("AES-NI-SSE": AES-NI + SSSE3 without AVX, legacy SSE encoding, e.g.
 * Westmere, Silvermont, Goldmont and Tremont cores).
 *
 * Include after the target pragma, with HIAE_IMPL_NAME, HIAE_IMPL_SYMBOL and
 * optionally HIAE_AESNI_USE_ASM defined.
 *
 * Short records use intrinsics. Seal stages the state in a local array for
 * messages of at least HIAE_AESNI_SEAL_MIN bytes, which lets the compiler keep
 * the 16 words in registers. With HIAE_AESNI_USE_ASM, open uses the generated,
 * scheduled inline-asm kernel (asm/hiae_aesni_dec_asm.h, AVX encoding) for a
 * 256-byte-aligned prefix of at least HIAE_AESNI_DEC_MIN bytes. The cutoffs
 * come from Zen 4 measurements of the AVX build and can be overridden.
 */
#ifndef HIAE_AESNI_BODY_H
#define HIAE_AESNI_BODY_H

#include "HiAE_x86_common.h"

#ifdef HIAE_AESNI_USE_ASM
#    include "asm/hiae_aesni_dec_asm.h"
#endif

#ifndef HIAE_AESNI_SEAL_MIN
#    define HIAE_AESNI_SEAL_MIN 2048
#endif
#ifndef HIAE_AESNI_DEC_MIN
#    define HIAE_AESNI_DEC_MIN 1024
#endif

static void
hiae_core_absorb(DATA128b *state, const uint8_t *ad, size_t len)
{
    size_t         i      = 0;
    size_t         prefix = len - len % UNROLL_BLOCK_SIZE;
    const uint8_t *src    = ad;
    DATA128b       tmp[STATE], M[STATE];

    for (; i < prefix; i += UNROLL_BLOCK_SIZE) {
        AD_UPDATE;
    }
    hiae_x86_absorb_tail(state, ad, i, len);
}

/* use_local is a constant in each always-inline call below. */
static inline __attribute__((always_inline)) void
hiae_aesni_enc(DATA128b *state_io, uint8_t *dst, const uint8_t *src, size_t size, int use_local)
{
    size_t    rest   = size % UNROLL_BLOCK_SIZE;
    size_t    prefix = size - rest;
    DATA128b *state  = state_io;
    HIAE_ALIGN(16) DATA128b local_state[STATE];
    if (use_local) {
        memcpy(local_state, state_io, sizeof(local_state));
        state = local_state;
    }
    DATA128b M[STATE], C[STATE];
    for (size_t i = 0; i < prefix; i += UNROLL_BLOCK_SIZE) {
        ENCRYPT;
    }
    hiae_x86_enc_tail(state, dst, src, prefix, rest);
    if (use_local)
        memcpy(state_io, local_state, sizeof(local_state));
}

/*
 * HIAE_NOIPA: when GCC specializes this function for its static callers, the
 * register allocation of the staged bulk loop gets worse (seal at 64 KiB:
 * about 240 instead of 272 Gbit/s on Zen 4, -march=x86-64-v3, GCC 13).
 */
static HIAE_NOIPA void
hiae_core_enc(DATA128b *state, uint8_t *ci, const uint8_t *mi, size_t size)
{
    if (size >= HIAE_AESNI_SEAL_MIN)
        hiae_aesni_enc(state, ci, mi, size, 1);
    else
        hiae_aesni_enc(state, ci, mi, size, 0);
}

static void
hiae_core_dec(DATA128b *state, uint8_t *dst, const uint8_t *src, size_t size)
{
    size_t   rest   = size % UNROLL_BLOCK_SIZE;
    size_t   prefix = size - rest;
    DATA128b M[STATE], C[STATE], tmp[STATE];

#ifdef HIAE_AESNI_USE_ASM
    if (prefix >= HIAE_AESNI_DEC_MIN) {
        __asm__ volatile(HIAE_AESNI_DEC_TSR
                         :
                         : "r"(dst), "r"(src), "r"(prefix), "r"(state),
                           "m"(*(const DATA128b *) TAP_IDX)
                         : "%rax", "%xmm0", "%xmm1", "%xmm2", "%xmm3", "%xmm4", "%xmm5", "%xmm6",
                           "%xmm7", "%xmm8", "%xmm9", "%xmm10", "%xmm11", "%xmm12", "%xmm13",
                           "%xmm14", "%xmm15", "cc", "memory");
    } else
#endif
    {
        for (size_t i = 0; i < prefix; i += UNROLL_BLOCK_SIZE) {
            DECRYPT;
        }
    }
    hiae_x86_dec_tail(state, dst, src, prefix, rest);
}

#define HIAE_STATE_INPLACE 1 /* __m128i may alias the caller's bytes */
#include "HiAE_impl_template.h"

#endif /* HIAE_AESNI_BODY_H */
