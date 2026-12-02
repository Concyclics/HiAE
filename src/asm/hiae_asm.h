/*
 * Shared definitions for the HiAE assembly kernels (preprocessed .S files).
 *
 * Every kernel file starts with
 *
 *     #include "../hiae_asm.h"
 *     #if HIAE_ASM_X86_64          (or HIAE_ASM_AARCH64)
 *     ...
 *     #endif
 *     HIAE_ASM_FILE_END
 *
 * so that the file assembles to an empty object on every other target. The
 * conditions are those of src/common/hiae_asm_config.h, which the C side
 * uses to decide whether to reference the kernels.
 *
 * Functions are declared with the assembler macros
 *
 *     hiae_func   hiae_k_<id>_enc     (global, hidden, 64-byte aligned,
 *                                      endbr64 / bti c when enabled)
 *     ...
 *     hiae_endfunc hiae_k_<id>_enc
 *
 * Do not use ';' to separate statements: it starts a comment in Apple's
 * AArch64 assembler. Write one statement per line or use .macro.
 */
#ifndef HIAE_ASM_H
#define HIAE_ASM_H

#include "../common/hiae_asm_config.h"

#if defined(HIAE_X86_KERNELS)
#    define HIAE_ASM_X86_64 1
#else
#    define HIAE_ASM_X86_64 0
#endif
#if defined(HIAE_ARM_KERNELS)
#    define HIAE_ASM_AARCH64 1
#else
#    define HIAE_ASM_AARCH64 0
#endif

#if defined(__APPLE__)
#    define HIAE_SYM(name) _##name
#else
#    define HIAE_SYM(name) name
#endif

/* Read-only data section (constants, shuffle masks). */
#if defined(__APPLE__)
#    define HIAE_RODATA .section __TEXT,__const
#else
#    define HIAE_RODATA .section .rodata
#endif
#define HIAE_TEXT .text

/*
 * ELF GNU property note, so that linking these objects keeps the
 * control-flow protection of a binary built with -fcf-protection (x86 IBT /
 * shadow stack: every function starts with endbr64, uses only direct
 * branches internally and returns normally) or -mbranch-protection (AArch64
 * BTI: "bti c" at every entry; PAC: leaf functions never spill the link
 * register). ';' separates statements on ELF assemblers.
 */
#if defined(__ELF__) && defined(__x86_64__) && defined(__CET__)
#    define HIAE_GNU_PROPERTY                                                              \
        .pushsection .note.gnu.property, "a";                                               \
        .p2align 3;                                                                         \
        .long 4;                                                                            \
        .long 16;                                                                           \
        .long 5;                                                                            \
        .asciz "GNU";                                                                       \
        .long 0xc0000002;                                                                   \
        .long 4;                                                                            \
        .long (__CET__ & 3);                                                                \
        .long 0;                                                                            \
        .popsection
#elif defined(__ELF__) && defined(__aarch64__) &&                                          \
    (defined(__ARM_FEATURE_BTI_DEFAULT) || defined(__ARM_FEATURE_PAC_DEFAULT))
#    if defined(__ARM_FEATURE_BTI_DEFAULT)
#        define HIAE_GNU_PROPERTY_BTI 1
#    else
#        define HIAE_GNU_PROPERTY_BTI 0
#    endif
#    if defined(__ARM_FEATURE_PAC_DEFAULT)
#        define HIAE_GNU_PROPERTY_PAC 2
#    else
#        define HIAE_GNU_PROPERTY_PAC 0
#    endif
#    define HIAE_GNU_PROPERTY                                                              \
        .pushsection .note.gnu.property, "a";                                               \
        .p2align 3;                                                                         \
        .long 4;                                                                            \
        .long 16;                                                                           \
        .long 5;                                                                            \
        .asciz "GNU";                                                                       \
        .long 0xc0000000;                                                                   \
        .long 4;                                                                            \
        .long (HIAE_GNU_PROPERTY_BTI | HIAE_GNU_PROPERTY_PAC);                              \
        .long 0;                                                                            \
        .popsection
#else
#    define HIAE_GNU_PROPERTY
#endif

#if defined(__ELF__)
#    define HIAE_ASM_FILE_END .section .note.GNU-stack, "", %progbits; HIAE_GNU_PROPERTY
#else
#    define HIAE_ASM_FILE_END
#endif

#if HIAE_ASM_X86_64 || HIAE_ASM_AARCH64
.macro hiae_func name
    HIAE_TEXT
    .p2align 6
#    if defined(__APPLE__)
    .globl _\name
    .private_extern _\name
_\name:
#    else
    .globl \name
    .hidden \name
    .type \name, %function
\name:
#    endif
#    if defined(__x86_64__) && defined(__CET__)
    endbr64
#    elif defined(__aarch64__) && defined(__ARM_FEATURE_BTI_DEFAULT)
    bti c
#    endif
.endm

.macro hiae_endfunc name
#    if !defined(__APPLE__)
    .size \name, . - \name
#    endif
.endm

/* Local data label: hiae_data_label name -> name: (file-local). */
.macro hiae_data_label name
    .p2align 6
\name:
.endm
#endif

#endif /* HIAE_ASM_H */
