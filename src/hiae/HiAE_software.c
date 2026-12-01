/*
 * HiAE portable software backend: table-based AES from softaes.h, or the
 * vector-permute AES of softaes.h on WebAssembly SIMD128.
 *
 * The universal fallback: built whenever the compilation baseline does not
 * guarantee hardware AES (see cpu.h). The table lookups are not constant-time;
 * on x86-64 with SSSE3 and on AArch64 the dispatcher prefers the constant-time
 * SSSE3-VPERM and NEON-VPERM backends.
 */
#include "HiAE_internal.h"

#ifndef HIAE_HAS_HW_AES

#    define FAVOR_PERFORMANCE
#    include "softaes.h"

typedef SoftAesBlock DATA128b;
#    define SIMD_LOAD(x)     softaes_block_load(x)
#    define SIMD_STORE(x, y) softaes_block_store(x, y)
#    define SIMD_XOR(x, y)   softaes_block_xor(x, y)
#    define SIMD_AND(x, y)   softaes_block_and(x, y)
#    define SIMD_ZERO_128()  softaes_block_zero()
#    define XAESL(x, y)      softaes_block_xaesl(x, y)

#    ifdef SOFTAES_SIMD128
#        define AESL_NC(x)     softaes_block_aesl_nc(x)
#        define XAESL_NC(x, y) softaes_block_aesl_nc(softaes_block_xor((x), (y)))
#        define AESL_C63()     softaes_block_c63()
#    else
#        define AESL_NC(x)     softaes_block_aesl(x)
#        define XAESL_NC(x, y) softaes_block_xaesl(x, y)
#        define AESL_C63()     SIMD_ZERO_128()
/* The scalar rounds inline well; only the SIMD128 path needs out-of-line chunks. */
#        define HIAE_SOFT_CHUNK_FN static inline void
#    endif

/* ROTL40 tap: output byte b reads input byte (b - 5) mod 16. */
#    ifdef SOFTAES_SIMD128
static inline DATA128b
TAP(const DATA128b x)
{
    return SOFTAES_SWIZZLE(x, wasm_i8x16_const(HIAE_TAP_IDX_BYTES));
}
#    else
/* On little-endian 32-bit words: out.w[i] = w[i-1] << 8 | w[i-2] >> 24. */
static inline DATA128b
TAP(const DATA128b x)
{
    const DATA128b out = { (x.w3 << 8) | (x.w2 >> 24), (x.w0 << 8) | (x.w3 >> 24),
                           (x.w1 << 8) | (x.w0 >> 24), (x.w2 << 8) | (x.w1 >> 24) };
    return out;
}
#    endif

/* softaes.h helpers this backend does not use */
#    define HIAE_SOFT_INIT_HOOK() ((void) softaes_block_load64x2, (void) softaes_block_encrypt)

#    include "HiAE_soft_body.h"

#    define HIAE_IMPL_NAME   "Software"
#    define HIAE_IMPL_SYMBOL hiae_software_impl
#    include "HiAE_impl_template.h"

#else
typedef int hiae_software_not_built; /* avoid an empty translation unit */
#endif /* !HIAE_HAS_HW_AES */
