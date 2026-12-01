/*
 * HiAE AES-NI backend: x86-64 with AES-NI and AVX (VEX encoding), with the
 * scheduled inline-asm open kernel. See HiAE_aesni_body.h.
 */
#include "HiAE_internal.h"

#if defined(HIAE_ARCH_X86_64) && (!defined(_MSC_VER) || defined(__clang__))

#    ifdef __clang__
#        pragma clang attribute push(__attribute__((target("aes,ssse3,avx"))), apply_to = function)
#    elif defined(__GNUC__)
#        pragma GCC target("aes,ssse3,avx")
#    endif

#    ifdef HIAE_HAVE_X86_ASM
#        define HIAE_AESNI_USE_ASM 1
#    endif
#    define HIAE_IMPL_NAME   "AES-NI"
#    define HIAE_IMPL_SYMBOL hiae_aesni_impl
#    include "HiAE_aesni_body.h"

#    ifdef __clang__
#        pragma clang attribute pop
#    endif

#else
HIAE_IMPL_STUB(hiae_aesni_impl);
#endif
