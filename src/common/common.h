#ifndef hiae_common_H
#define hiae_common_H

/*
 * Compiler / target capability detection shared by every translation unit.
 * Adapted from libhiae (MIT, see licenses/libhiae-LICENSE).
 *
 * Every implementation file and the dispatcher include this header, so all
 * of them agree on which implementations exist.
 */

#include <stddef.h>
#include <stdint.h>

#include <assert.h>
#include <string.h>

#ifdef __linux__
#    define HAVE_SYS_AUXV_H
#    define HAVE_GETAUXVAL
#endif
#ifdef __ANDROID_API__
#    if __ANDROID_API__ < 18
#        undef HAVE_GETAUXVAL
#    endif
#    define HAVE_ANDROID_GETCPUFEATURES
#endif

#if defined(__x86_64__) || defined(_M_AMD64)
#    define HIAE_ARCH_X86_64 1
#endif
#if defined(__aarch64__) || defined(_M_ARM64) || defined(__arm64__)
#    define HIAE_ARCH_AARCH64 1
#endif

#if defined(__i386__) || defined(_M_IX86) || defined(HIAE_ARCH_X86_64)
#    define HAVE_CPUID
#    if defined(__clang__) || defined(__GNUC__)
#        define HAVE_AVX_ASM
#    endif
#    define HAVE_AVXINTRIN_H
#    define HAVE_AVX2INTRIN_H
#    define HAVE_AVX512FINTRIN_H
#    define HAVE_WMMINTRIN_H
/* target pragmas don't define these flags on clang-cl (an alternative clang driver for Windows) */
#    if defined(__clang__) && defined(_MSC_BUILD) && defined(_MSC_VER) && \
        (defined(_M_IX86) || defined(_M_AMD64)) && !defined(__SSE3__)
#        undef __SSE3__
#        undef __SSSE3__
#        undef __SSE4_1__
#        undef __AVX__
#        undef __AVX2__
#        undef __AVX512F__
#        undef __AES__
#        undef __VAES__
#        define __SSE3__    1
#        define __SSSE3__   1
#        define __SSE4_1__  1
#        define __AVX__     1
#        define __AVX2__    1
#        define __AVX512F__ 1
#        define __AES__     1
#        define __VAES__    1
/*
 * The macros above describe the compiler, not the CPU the code will run on,
 * and must never decide which implementations get compiled in. See cpu.h.
 */
#        define HIAE_ISA_MACROS_SYNTHESIZED 1
#    endif
#endif

#ifdef DISABLE_AVX512
#    undef HAVE_AVX512FINTRIN_H
#endif

/*
 * The hand-scheduled x86 kernels are GNU-style inline assembly. They are
 * available with GCC and Clang (including clang-cl), never with MSVC proper.
 */
#if defined(HIAE_ARCH_X86_64) && (defined(__GNUC__) || defined(__clang__)) && \
    !defined(HIAE_NO_ASM)
#    define HIAE_HAVE_X86_ASM 1
#endif

/* GCC copies a zeroed register before every AESE, which is slow. A fresh zero avoids the copy. */
#if defined(__aarch64__) && defined(__GNUC__) && !defined(__clang__)
#    define HIAE_NEON_ZERO()                                    \
        __extension__({                                         \
            uint8x16_t z_;                                      \
            __asm__ __volatile__("movi %0.16b, #0" : "=w"(z_)); \
            z_;                                                 \
        })
#endif

/*
 * Keeps GCC from specializing a function for its callers (IPA-SRA, IPA-RA,
 * ...). Used where that measurably degrades the register allocation of a
 * bulk loop. Clang has no equivalent; noinline keeps the function separate.
 */
#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ >= 8
#    define HIAE_NOIPA __attribute__((noipa))
#elif defined(__GNUC__) || defined(__clang__)
#    define HIAE_NOIPA __attribute__((noinline))
#else
#    define HIAE_NOIPA
#endif

#if defined(_MSC_VER) && !defined(__clang__)
#    define HIAE_NOINLINE __declspec(noinline)
#else
#    define HIAE_NOINLINE __attribute__((noinline))
#endif

#if defined(_MSC_VER) && !defined(__clang__)
#    define HIAE_ALIGN(x) __declspec(align(x))
#else
#    define HIAE_ALIGN(x) __attribute__((aligned(x)))
#endif

#endif /* hiae_common_H */
