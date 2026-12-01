/*
 * HiAE AES-NI-SSE backend: x86-64 with AES-NI and SSSE3 but without AVX
 * (legacy SSE encoding, no inline-asm kernel). See HiAE_aesni_body.h.
 *
 * Built when the compilation baseline does not already guarantee the AES-NI +
 * AVX backend (see cpu.h).
 */
#include "HiAE_internal.h"

#if defined(HIAE_ARCH_X86_64) && !defined(HIAE_HAS_HW_AES) && \
    (!defined(_MSC_VER) || defined(__clang__))

#    ifdef __clang__
#        pragma clang attribute push(__attribute__((target("aes,ssse3"))), apply_to = function)
#    elif defined(__GNUC__)
#        pragma GCC target("aes,ssse3")
#    endif

#    define HIAE_IMPL_NAME   "AES-NI-SSE"
#    define HIAE_IMPL_SYMBOL hiae_aesni_sse_impl
#    include "HiAE_aesni_body.h"

#    ifdef __clang__
#        pragma clang attribute pop
#    endif

#else
HIAE_IMPL_STUB(hiae_aesni_sse_impl);
#endif
