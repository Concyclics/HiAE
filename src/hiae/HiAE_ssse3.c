/*
 * HiAE SSSE3-VPERM backend: x86-64 without AES-NI (or AES-NI without the
 * AVX/SSE paths), with the constant-time vector-permute AES round of
 * HiAE_vperm.h on PSHUFB.
 *
 * Built when the compilation baseline does not guarantee AES-NI (see cpu.h).
 * Baseline implementation: the state lives in memory between rounds (16 XMM
 * registers cannot hold the state and the 13 vpaes constants).
 */
#include "HiAE_internal.h"

#if defined(HIAE_ARCH_X86_64) && !defined(HIAE_HAS_HW_AES)

#    ifdef __clang__
#        pragma clang attribute push(__attribute__((target("ssse3"))), apply_to = function)
#    elif defined(__GNUC__)
#        pragma GCC target("ssse3")
#    endif

#    include <tmmintrin.h>

typedef __m128i DATA128b;
#    define SIMD_LOAD(x)     _mm_loadu_si128((const __m128i *) (x))
#    define SIMD_STORE(x, y) _mm_storeu_si128((__m128i *) (x), y)
#    define SIMD_XOR(x, y)   _mm_xor_si128(x, y)
#    define SIMD_AND(x, y)   _mm_and_si128(x, y)
#    define SIMD_ZERO_128()  _mm_setzero_si128()

#    define VP_T            __m128i
#    define VP_LOAD(p)      _mm_load_si128((const __m128i *) (p))
#    define VP_SHUF(t, idx) _mm_shuffle_epi8((t), (idx))
#    define VP_XOR(a, b)    _mm_xor_si128(a, b)
#    define VP_AND(a, b)    _mm_and_si128(a, b)
#    define VP_SHR4(x)      _mm_srli_epi16((x), 4)
#    include "HiAE_vperm.h"

HIAE_ALIGN(16) static const uint8_t TAP_IDX[16] = { HIAE_TAP_IDX_BYTES };
#    define TAP(x) _mm_shuffle_epi8((x), _mm_load_si128((const __m128i *) TAP_IDX))

#    include "HiAE_soft_body.h"

#    define HIAE_IMPL_NAME     "SSSE3-VPERM"
#    define HIAE_IMPL_SYMBOL   hiae_ssse3_impl
#    define HIAE_STATE_INPLACE 1 /* __m128i may alias the caller's bytes */
#    include "HiAE_impl_template.h"

#    ifdef __clang__
#        pragma clang attribute pop
#    endif

#else
HIAE_IMPL_STUB(hiae_ssse3_impl);
#endif
