/*
 * HiAE VAES+AVX512 backend (x86-64 with AES, VAES and AVX-512 F/VL/BW).
 *
 * With standalone assembly (HIAE_X86_KERNELS), the dispatcher activates the
 * kernel set chosen for the running microarchitecture (kernels_x86_vaes.c,
 * src/asm/x86_64/hiae_vaes_*.S). The intrinsics below are the reference
 * implementation of this backend: they run when no kernel set applies or
 * when "intrin" is forced. Tails use masked byte loads and stores.
 */
#include "HiAE_internal.h"

#if defined(HIAE_ARCH_X86_64) && (defined(__GNUC__) || defined(__clang__)) && \
    !defined(DISABLE_AVX512)

#    ifdef __clang__
#        if __clang_major__ >= 18 && __clang_major__ < 22
#            pragma clang attribute push(                                                          \
                __attribute__((target("aes,vaes,avx512f,avx512vl,avx512bw,evex512"))),            \
                apply_to = function)
#        else
#            pragma clang attribute push(                                                          \
                __attribute__((target("aes,vaes,avx512f,avx512vl,avx512bw"))), apply_to = function)
#        endif
#    elif defined(__GNUC__)
#        pragma GCC target("aes,vaes,avx512f,avx512vl,avx512bw")
#    endif

#    define HIAE_VAES_MASKED_TAIL 1
#    include "HiAE_x86_common.h"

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
    if (len != prefix)
        hiae_short_blocks(state, NULL, ad + prefix, len - prefix, HIAE_AD);
}

static void
hiae_core_enc(DATA128b *state, uint8_t *dst, const uint8_t *src, size_t size)
{
    size_t   rest   = size % UNROLL_BLOCK_SIZE;
    size_t   prefix = size - rest;
    DATA128b M[STATE], C[STATE];

    for (size_t i = 0; i < prefix; i += UNROLL_BLOCK_SIZE) {
        ENCRYPT;
    }
    if (rest != 0)
        hiae_short_blocks(state, dst + prefix, src + prefix, rest, HIAE_ENC);
}

static void
hiae_core_dec(DATA128b *state, uint8_t *dst, const uint8_t *src, size_t size)
{
    size_t   rest   = size % UNROLL_BLOCK_SIZE;
    size_t   prefix = size - rest;
    DATA128b M[STATE], C[STATE], tmp[STATE];

    for (size_t i = 0; i < prefix; i += UNROLL_BLOCK_SIZE) {
        DECRYPT;
    }
    if (rest != 0)
        hiae_short_blocks(state, dst + prefix, src + prefix, rest, HIAE_DEC);
}

#    define HIAE_IMPL_NAME     "VAES+AVX512"
#    define HIAE_IMPL_SYMBOL   hiae_vaes_avx512_impl
#    define HIAE_STATE_INPLACE 1 /* __m128i may alias the caller's bytes */
#    ifdef HIAE_X86_KERNELS
#        define HIAE_KERNEL_FAMILY HIAE_KFAM_VAES
#    endif
#    include "HiAE_impl_template.h"

#    ifdef __clang__
#        pragma clang attribute pop
#    endif

#else
HIAE_IMPL_STUB(hiae_vaes_avx512_impl);
#endif
