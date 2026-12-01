/*
 * HiAE ARM SHA3 backend (AArch64 with the AES and SHA3 extensions): the NEON
 * backend with EOR3 three-way XORs in the keystream and the tag.
 */
#include "HiAE_internal.h"

#if defined(HIAE_ARCH_AARCH64) || defined(HIAE_NEON_EMULATION)

#    if defined(HIAE_ARCH_AARCH64)
/* The compiler flags may already include AES and SHA3 (e.g. -mcpu=native). Then no target pragma
 * is needed, and GCC 13's arch= pragma below would lower the architecture, which breaks inlining
 * of always_inline library functions such as the fortified memcpy. */
#        if defined(__ARM_FEATURE_SHA3) && (defined(__ARM_FEATURE_AES) || defined(__ARM_FEATURE_CRYPTO))
#            define HIAE_SHA3_IN_BASELINE 1
#        endif
#        ifndef __ARM_FEATURE_CRYPTO
#            define __ARM_FEATURE_CRYPTO 1
#        endif
#        ifndef __ARM_FEATURE_AES
#            define __ARM_FEATURE_AES 1
#        endif
#        ifndef __ARM_FEATURE_SHA3
#            define __ARM_FEATURE_SHA3 1
#        endif
#        ifdef __clang__
#            pragma clang attribute push(                                                      \
                __attribute__((target("neon,crypto,aes,sha3,fuse-aes"))), apply_to = function)
#        elif defined(__GNUC__) && !defined(HIAE_SHA3_IN_BASELINE)
#            if __GNUC__ < 14
#                pragma GCC target("arch=armv8.2-a+simd+crypto+sha3")
#            else
#                pragma GCC target("+simd+crypto+sha3")
#            endif
#        endif
#    endif

#    define HIAE_NEON_EOR3 1
#    include "HiAE_neon.h"

#    define HIAE_IMPL_NAME   "ARM SHA3"
#    define HIAE_IMPL_SYMBOL hiae_arm_sha3_impl
#    ifdef HIAE_ARM_KERNELS
#        define HIAE_KERNEL_FAMILY HIAE_KFAM_ARM_SHA3
#    endif
#    include "HiAE_impl_template.h"

#    if defined(HIAE_ARCH_AARCH64) && defined(__clang__)
#        pragma clang attribute pop
#    endif

#else
HIAE_IMPL_STUB(hiae_arm_sha3_impl);
#endif
