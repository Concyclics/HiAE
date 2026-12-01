/*
 * Which standalone assembly kernels (src/asm) exist for this target.
 *
 * Pure preprocessor logic, included by both the C sources (common.h) and the
 * .S files (src/asm/hiae_asm.h), so both sides always agree. Kernels follow
 * the System V x86-64 / AAPCS64 calling conventions and are therefore built
 * for ELF and Mach-O only, never for Windows.
 *
 * HIAE_NO_ASM disables every kernel; the intrinsic backends remain.
 */
#ifndef HIAE_ASM_CONFIG_H
#define HIAE_ASM_CONFIG_H

#if !defined(HIAE_NO_ASM) && !defined(_WIN32) && !defined(__CYGWIN__) && \
    (defined(__ELF__) || defined(__APPLE__)) && (defined(__GNUC__) || defined(__clang__))
#    if defined(__x86_64__) && !defined(__ILP32__)
#        define HIAE_X86_KERNELS 1
#    endif
#    if defined(__aarch64__) && !defined(__AARCH64EB__) && !defined(__ILP32__)
#        define HIAE_ARM_KERNELS 1
#    endif
#endif

#endif /* HIAE_ASM_CONFIG_H */
