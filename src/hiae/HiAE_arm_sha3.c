/*
 * HiAE ARM SHA3 backend (AArch64 with the AES and SHA3 extensions): the NEON
 * backend with EOR3 three-way XORs in the keystream and the tag.
 */

/* GCC: the target pragma comes before every include, so that all functions of this file, the
 * inline helpers and glibc's always_inline (fortified) wrappers included, share one target:
 *  - flags that already include AES and SHA3 (e.g. -mcpu=native on Neoverse V2/V3): no pragma;
 *  - GCC 14+, or an Armv9 baseline: "+simd+crypto+sha3" adds the extensions and keeps the rest
 *    of the baseline (SVE, CPU-specific features of -mcpu=...);
 *  - GCC 13 with an Armv8 baseline: GCC 13's arm_neon.h marks the SHA3 intrinsics
 *    arch=armv8.2-a+sha3, so the pragma must name that architecture. This file then has no
 *    function compiled for the wider baseline, so the assembler never meets SVE code after the
 *    narrower .arch directive, and no inlining mismatch arises from -mcpu=... features. */
#if defined(__aarch64__) && defined(__GNUC__) && !defined(__clang__)
#    if defined(__ARM_FEATURE_SHA3) && (defined(__ARM_FEATURE_AES) || defined(__ARM_FEATURE_CRYPTO))
#        define HIAE_SHA3_IN_BASELINE 1
#    elif __GNUC__ >= 14 || __ARM_ARCH >= 9
#        pragma GCC target("+simd+crypto+sha3")
#    else
#        pragma GCC target("arch=armv8.2-a+simd+crypto+sha3")
#    endif
#endif

#include "HiAE_internal.h"

#if defined(HIAE_ARCH_AARCH64) || defined(HIAE_NEON_EMULATION)

#    if defined(HIAE_ARCH_AARCH64)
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
