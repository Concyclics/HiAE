#ifndef HIAE_INTERNAL_H
#define HIAE_INTERNAL_H

#include "../common/common.h"
#include "../common/cpu.h"
#include "HiAE.h"

/* Implementation function table; one instance per backend. */
typedef struct {
    const char *name; /* NULL when the backend is not compiled for this target */
    void (*init)(HiAE_state_t *state, const uint8_t *key, const uint8_t *nonce);
    void (*absorb)(HiAE_state_t *state, const uint8_t *ad, size_t len);
    void (*finalize)(HiAE_state_t *state, uint64_t ad_len, uint64_t msg_len, uint8_t *tag);
    int (*verify)(HiAE_state_t *state, uint64_t ad_len, uint64_t msg_len, const uint8_t *tag);
    void (*enc)(HiAE_state_t *state, uint8_t *ci, const uint8_t *mi, size_t size);
    void (*dec)(HiAE_state_t *state, uint8_t *mi, const uint8_t *ci, size_t size);
    void (*enc_partial_noupdate)(HiAE_state_t *state, uint8_t *ci, const uint8_t *mi, size_t size);
    void (*dec_partial_noupdate)(HiAE_state_t *state, uint8_t *mi, const uint8_t *ci, size_t size);
    int (*encrypt)(const uint8_t *key, const uint8_t *nonce, const uint8_t *msg, uint8_t *ct,
                   size_t msg_len, const uint8_t *ad, size_t ad_len, uint8_t *tag);
    int (*decrypt)(const uint8_t *key, const uint8_t *nonce, uint8_t *msg, const uint8_t *ct,
                   size_t ct_len, const uint8_t *ad, size_t ad_len, const uint8_t *tag);
    int (*mac)(const uint8_t *key, const uint8_t *nonce, const uint8_t *data, size_t data_len,
               uint8_t *tag);
} HiAE_impl_t;

/* Backends (see HiAE.c for selection). A table with name == NULL is a stub. */
#ifndef HIAE_HAS_HW_AES
extern const HiAE_impl_t hiae_software_impl;
#endif
extern const HiAE_impl_t hiae_vaes_avx512_impl; /* x86-64: AES + VAES + AVX-512 F/VL/BW */
extern const HiAE_impl_t hiae_aesni_impl;       /* x86-64: AES-NI + AVX */
extern const HiAE_impl_t hiae_aesni_sse_impl;   /* x86-64: AES-NI + SSSE3, no AVX */
extern const HiAE_impl_t hiae_ssse3_impl;       /* x86-64: SSSE3 vector-permute AES */
extern const HiAE_impl_t hiae_arm_sha3_impl;    /* AArch64: AES + SHA3 */
extern const HiAE_impl_t hiae_arm_impl;         /* AArch64: AES */
extern const HiAE_impl_t hiae_neon_vperm_impl;  /* AArch64: NEON vector-permute AES */

/* Table of a backend that is not built for this target. */
#define HIAE_IMPL_STUB(sym) const HiAE_impl_t sym = { .name = NULL }

/*
 * State layout. Words are indexed in logical order before a block; the bulk
 * loops avoid the rotation by unrolling 16 blocks (one full state cycle).
 *
 *   T     = AESL(S[P_0] ^ S[P_1]) ^ M
 *   C     = T ^ ROTL40(S[P_7])
 *   S[0]  = AESL(S[P_4]) ^ T,  S[I_1] ^= M,  S[I_2] ^= M,  rotate left by one word
 */
#define P_0 0
#define P_1 1
#define P_4 13
#define P_7 9
#define I_1 3
#define I_2 13

#define UNROLL_BLOCK_SIZE 256 /* STATE * BLOCK_SIZE */
#define BLOCK_SIZE        16
#define STATE             16

/*
 * ROTL40 output tap: a 40-bit left rotation of S[P_7] read as a little-endian
 * 128-bit integer. Output byte b reads input byte (b - 5) mod 16.
 */
#define HIAE_TAP_IDX_BYTES 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10

/* Compile-time implementation forcing (equivalent to HiAE_force_implementation()). */
#ifdef HIAE_FORCE_SOFTWARE
#    define HIAE_FORCED_IMPL "Software"
#endif
#ifdef HIAE_FORCE_AESNI
#    define HIAE_FORCED_IMPL "AES-NI"
#endif
#ifdef HIAE_FORCE_VAES_AVX512
#    define HIAE_FORCED_IMPL "VAES+AVX512"
#endif
#ifdef HIAE_FORCE_ARM
#    define HIAE_FORCED_IMPL "ARM NEON"
#endif
#ifdef HIAE_FORCE_ARM_SHA3
#    define HIAE_FORCED_IMPL "ARM SHA3"
#endif
#ifdef HIAE_FORCE_AESNI_SSE
#    define HIAE_FORCED_IMPL "AES-NI-SSE"
#endif
#ifdef HIAE_FORCE_SSSE3
#    define HIAE_FORCED_IMPL "SSSE3-VPERM"
#endif
#ifdef HIAE_FORCE_NEON_VPERM
#    define HIAE_FORCED_IMPL "NEON-VPERM"
#endif

/* Initialization constants (fractional digits of pi, see docs/rotl40.md). */
static const uint8_t HIAE_C0[BLOCK_SIZE] = { 0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d,
                                             0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34 };
static const uint8_t HIAE_C1[BLOCK_SIZE] = { 0x4a, 0x40, 0x93, 0x82, 0x22, 0x99, 0xf3, 0x1d,
                                             0x00, 0x82, 0xef, 0xa9, 0x8e, 0xc4, 0xe6, 0xc8 };

/* Finalizes the state and checks the tag without exposing the computed one. */
int hiae_verify(HiAE_state_t *state, uint64_t ad_len, uint64_t msg_len, const uint8_t *tag);

/* The 16-byte block of the two lengths in bits, little-endian. */
static inline void
hiae_length_block(uint8_t out[BLOCK_SIZE], uint64_t ad_len, uint64_t msg_len)
{
    uint64_t bits[2] = { ad_len * 8, msg_len * 8 };
    for (int i = 0; i < 8; i++) {
        out[i]     = (uint8_t) (bits[0] >> (8 * i));
        out[8 + i] = (uint8_t) (bits[1] >> (8 * i));
    }
}

/* Constant-time comparison; returns 0 if equal, -1 otherwise. */
static inline int
hiae_constant_time_compare(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint16_t acc = 0U;
    size_t   i   = 0U;

#if defined(__GNUC__) || defined(__clang__)
    {
        uint64_t acc64 = 0U;
        uint64_t a64, b64;

        for (; i + 8U <= len; i += 8U) {
            memcpy(&a64, a + i, sizeof a64);
            memcpy(&b64, b + i, sizeof b64);
            acc64 |= a64 ^ b64;
        }
        acc64 |= acc64 >> 32;
        acc64 |= acc64 >> 16;
        acc64 |= acc64 >> 8;
        acc = (uint16_t) (acc64 & 0xffU);
    }
#endif
    for (; i < len; i++) {
        acc |= a[i] ^ b[i];
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(acc) :);
    acc--;
    acc >>= 15;

    return (int) acc - 1;
#else
    {
        volatile uint16_t result = acc;

        return -(result != 0);
    }
#endif
}

/* Zeroization that the compiler cannot remove. */
static inline void
hiae_memzero(void *p, size_t len)
{
#if defined(__GNUC__) || defined(__clang__)
    memset(p, 0, len);
    __asm__ __volatile__("" : : "r"(p) : "memory");
#else
    volatile uint8_t *v = (volatile uint8_t *) p;
    while (len--) {
        *v++ = 0;
    }
#endif
}

#endif /* HIAE_INTERNAL_H */
