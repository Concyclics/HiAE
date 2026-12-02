#ifndef hiae_cpu_H
#define hiae_cpu_H

#include "common.h"

/*
 * HIAE_HAS_HW_AES is set when the compilation baseline itself guarantees that
 * a hardware implementation is present (x86-64: AES-NI + AVX; AArch64: the
 * AES extension). In that case the fallback backends for weaker CPUs
 * (AES-NI-SSE, SSSE3-VPERM, NEON-VPERM, Software) are not compiled in.
 *
 * Every translation unit that needs to know whether the software
 * implementation exists must test this macro, and only this macro. Testing
 * __AES__ & friends directly is not equivalent: on clang-cl they are
 * synthesized in common.h and then describe the compiler, not the target CPU.
 */

/* Hardware backends exist for AArch64 and x86-64 only (GCC/Clang on x86-64). */
#if defined(HIAE_ARCH_AARCH64)
#    if defined(__ARM_FEATURE_CRYPTO) || defined(__ARM_FEATURE_AES) || defined(_M_ARM64)
#        define HIAE_HAS_HW_AES
#    endif
#elif defined(HIAE_ARCH_X86_64) && !defined(HIAE_ISA_MACROS_SYNTHESIZED) && \
    (defined(__GNUC__) || defined(__clang__))
/* The AES-NI backend needs AES-NI, SSSE3 (PSHUFB for the ROTL40 tap) and AVX. */
#    if defined(__AES__) && defined(__AVX__)
#        define HIAE_HAS_HW_AES
#    endif
#endif

#if defined(__ARM_FEATURE_SHA3)
#    define HIAE_HAS_HW_SHA3
#endif

#endif /* hiae_cpu_H */
