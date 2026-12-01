/*
 * HiAE ARM NEON backend (AArch64 with the AES extension).
 */
#include "HiAE_internal.h"

#if defined(HIAE_ARCH_AARCH64) || defined(HIAE_NEON_EMULATION)

#    if defined(HIAE_ARCH_AARCH64)
#        ifndef __ARM_FEATURE_CRYPTO
#            define __ARM_FEATURE_CRYPTO 1
#        endif
#        ifndef __ARM_FEATURE_AES
#            define __ARM_FEATURE_AES 1
#        endif
#        ifdef __clang__
#            pragma clang attribute push(__attribute__((target("neon,crypto,aes,fuse-aes"))), \
                                         apply_to = function)
#        elif defined(__GNUC__)
#            pragma GCC target("+simd+crypto")
#        endif
#    endif

#    define HIAE_NEON_EOR3 0
#    include "HiAE_neon.h"

#    define HIAE_IMPL_NAME   "ARM NEON"
#    define HIAE_IMPL_SYMBOL hiae_arm_impl
#    ifdef HIAE_ARM_KERNELS
#        define HIAE_KERNEL_FAMILY HIAE_KFAM_ARM
#    endif
#    include "HiAE_impl_template.h"

#    if defined(HIAE_ARCH_AARCH64) && defined(__clang__)
#        pragma clang attribute pop
#    endif

#else
HIAE_IMPL_STUB(hiae_arm_impl);
#endif
