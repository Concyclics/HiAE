/*
 * x86-64 primitives shared by the AES-NI and VAES+AVX512 backends.
 *
 * Include after the backend's target pragma, so every function below is
 * compiled for that backend's instruction set. The per-block macros operate
 * on the variables `state` (DATA128b[STATE]), `tmp`, `src`, `dst` and `i` of
 * the enclosing function; the bulk macros process 16 blocks (one full state
 * rotation) without moving the state words.
 */
#ifndef HIAE_X86_COMMON_H
#define HIAE_X86_COMMON_H

#include <immintrin.h>
#include <wmmintrin.h>

typedef __m128i DATA128b;

#define SIMD_LOAD(x)     _mm_loadu_si128((const __m128i *) (x))
#define SIMD_STORE(x, y) _mm_storeu_si128((__m128i *) (x), y)
#define SIMD_XOR(x, y)   _mm_xor_si128(x, y)
#define SIMD_AND(x, y)   _mm_and_si128(x, y)
#define SIMD_ZERO_128()  _mm_setzero_si128()
#define AESENC(x, y)     _mm_aesenc_si128(x, y)

/* ROTL40 tap. */
HIAE_ALIGN(16) static const uint8_t TAP_IDX[16] = { HIAE_TAP_IDX_BYTES };
#define TAP(x) _mm_shuffle_epi8((x), SIMD_LOAD(TAP_IDX))

/* AESENC(x, y) = AESL(x) ^ y, so T = AESENC(S0 ^ S1, M) costs no extra XOR. */
#define UPDATE_STATE_offset(M, offset)                                                         \
    tmp[offset] = SIMD_XOR(state[(P_0 + offset) % STATE], state[(P_1 + offset) % STATE]);     \
    tmp[offset] = AESENC(tmp[offset], M);                                                      \
    state[(0 + offset) % STATE]   = AESENC(state[(P_4 + offset) % STATE], tmp[offset]);       \
    state[(I_1 + offset) % STATE] = SIMD_XOR(state[(I_1 + offset) % STATE], M);               \
    state[(I_2 + offset) % STATE] = SIMD_XOR(state[(I_2 + offset) % STATE], M);

#define KEYSTREAM_BLOCK(M, offset)                                                             \
    tmp[offset] = SIMD_XOR(state[(P_0 + offset) % STATE], state[(P_1 + offset) % STATE]);     \
    M           = AESENC(tmp[offset], M);                                                      \
    M           = SIMD_XOR(M, TAP(state[(P_7 + offset) % STATE]));

#define ENC_offset(M, C, offset)                                                               \
    C = SIMD_XOR(state[(P_0 + offset) % STATE], state[(P_1 + offset) % STATE]);               \
    C = AESENC(C, M);                                                                          \
    state[(0 + offset) % STATE]   = AESENC(state[(P_4 + offset) % STATE], C);                 \
    C                             = SIMD_XOR(C, TAP(state[(P_7 + offset) % STATE]));          \
    state[(I_1 + offset) % STATE] = SIMD_XOR(state[(I_1 + offset) % STATE], M);               \
    state[(I_2 + offset) % STATE] = SIMD_XOR(state[(I_2 + offset) % STATE], M);

#define DEC_offset(M, C, offset)                                                               \
    tmp[offset] = SIMD_XOR(state[(P_0 + offset) % STATE], state[(P_1 + offset) % STATE]);     \
    M           = SIMD_XOR(TAP(state[(P_7 + offset) % STATE]), C);                             \
    state[(0 + offset) % STATE]   = AESENC(state[(P_4 + offset) % STATE], M);                 \
    M                             = AESENC(tmp[offset], M);                                    \
    state[(I_1 + offset) % STATE] = SIMD_XOR(state[(I_1 + offset) % STATE], M);               \
    state[(I_2 + offset) % STATE] = SIMD_XOR(state[(I_2 + offset) % STATE], M);

#define LOAD_1BLOCK_offset(M, offset)  (M) = SIMD_LOAD(src + i + BLOCK_SIZE * (offset));
#define STORE_1BLOCK_offset(C, offset) SIMD_STORE(dst + i + BLOCK_SIZE * (offset), (C));

#define HIAE_X86_INLINE static inline __attribute__((always_inline))

#define HIAE_REP16(X) \
    X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7) X(8) X(9) X(10) X(11) X(12) X(13) X(14) X(15)

#define INIT_UPDATE(c0, c1)        \
    UPDATE_STATE_offset(c0, 0);    \
    UPDATE_STATE_offset(c1, 1);    \
    UPDATE_STATE_offset(c0, 2);    \
    UPDATE_STATE_offset(c1, 3);    \
    UPDATE_STATE_offset(c0, 4);    \
    UPDATE_STATE_offset(c1, 5);    \
    UPDATE_STATE_offset(c0, 6);    \
    UPDATE_STATE_offset(c1, 7);    \
    UPDATE_STATE_offset(c0, 8);    \
    UPDATE_STATE_offset(c1, 9);    \
    UPDATE_STATE_offset(c0, 10);   \
    UPDATE_STATE_offset(c1, 11);   \
    UPDATE_STATE_offset(c0, 12);   \
    UPDATE_STATE_offset(c1, 13);   \
    UPDATE_STATE_offset(c0, 14);   \
    UPDATE_STATE_offset(c1, 15);

#define HIAE_X86_LOAD_M(k)  LOAD_1BLOCK_offset(M[k], k)
#define HIAE_X86_LOAD_C(k)  LOAD_1BLOCK_offset(C[k], k)
#define HIAE_X86_UPD(k)     UPDATE_STATE_offset(M[k], k)
#define HIAE_X86_ENC(k)     ENC_offset(M[k], C[k], k)
#define HIAE_X86_DEC(k)     DEC_offset(M[k], C[k], k)
#define HIAE_X86_STORE_C(k) STORE_1BLOCK_offset(C[k], k)
#define HIAE_X86_STORE_M(k) STORE_1BLOCK_offset(M[k], k)

/* 256 bytes of AD, plaintext or ciphertext at src + i. */
#define AD_UPDATE HIAE_REP16(HIAE_X86_LOAD_M) HIAE_REP16(HIAE_X86_UPD)
#define ENCRYPT   HIAE_REP16(HIAE_X86_LOAD_M) HIAE_REP16(HIAE_X86_ENC) HIAE_REP16(HIAE_X86_STORE_C)
#define DECRYPT   HIAE_REP16(HIAE_X86_LOAD_C) HIAE_REP16(HIAE_X86_DEC) HIAE_REP16(HIAE_X86_STORE_M)

static void
hiae_core_init(DATA128b *state, const uint8_t *key, const uint8_t *nonce)
{
    DATA128b c0 = SIMD_LOAD(HIAE_C0);
    DATA128b c1 = SIMD_LOAD(HIAE_C1);
    DATA128b k0 = SIMD_LOAD(key);
    DATA128b k1 = SIMD_LOAD(key + 16);
    DATA128b N  = SIMD_LOAD(nonce);
    DATA128b ze = SIMD_ZERO_128();

    state[0]  = c0;
    state[1]  = k0;
    state[2]  = c0;
    state[3]  = N;
    state[4]  = ze;
    state[5]  = k0;
    state[6]  = ze;
    state[7]  = c1;
    state[8]  = k1;
    state[9]  = ze;
    state[10] = SIMD_XOR(N, k1);
    state[11] = c0;
    state[12] = c1;
    state[13] = k1;
    state[14] = ze;
    state[15] = SIMD_XOR(c0, c1);

    DATA128b tmp[STATE];
    INIT_UPDATE(k0, k1);
    INIT_UPDATE(k0, k1);
}

static void
hiae_core_finalize(DATA128b *state, uint64_t ad_len, uint64_t msg_len, uint8_t *tag)
{
    uint8_t lens[BLOCK_SIZE];
    hiae_length_block(lens, ad_len, msg_len);
    DATA128b temp, tmp[STATE];
    temp = SIMD_LOAD(lens);
    INIT_UPDATE(temp, temp);
    INIT_UPDATE(temp, temp);
    temp = state[0];
    for (size_t i = 1; i < STATE; ++i) {
        temp = SIMD_XOR(temp, state[i]);
    }
    SIMD_STORE(tag, temp);
}

/* The unrolled tail uses the same round primitives as the bulk kernels. */
#define HIAE_TAIL_INLINE HIAE_X86_INLINE

HIAE_TAIL_INLINE void
hiae_tail_absorb_word(DATA128b *state, DATA128b word, unsigned offset)
{
    DATA128b tmp[STATE];
    UPDATE_STATE_offset(word, offset);
}

HIAE_TAIL_INLINE DATA128b
hiae_tail_enc_word(DATA128b *state, DATA128b word, unsigned offset)
{
    DATA128b ct;
    ENC_offset(word, ct, offset);
    return ct;
}

HIAE_TAIL_INLINE DATA128b
hiae_tail_dec_word(DATA128b *state, DATA128b ct, unsigned offset)
{
    DATA128b tmp[STATE], word;
    DEC_offset(word, ct, offset);
    return word;
}

HIAE_TAIL_INLINE DATA128b
hiae_tail_keystream(const DATA128b *state, DATA128b word)
{
    DATA128b tmp[1];
    KEYSTREAM_BLOCK(word, 0);
    return word;
}

#ifndef HIAE_VAES_MASKED_TAIL
/* Two in-bounds 8-byte accesses cover lengths 8..15. Construct the high
 * lane from the non-overlapping suffix so the padded input is exactly zero. */
HIAE_TAIL_INLINE DATA128b
hiae_aesni_load_partial(const uint8_t *src, unsigned len)
{
    if (len >= 8) {
        int64_t first, last;
        memcpy(&first, src, sizeof first);
        memcpy(&last, src + (len - 8), sizeof last);
        DATA128b shift = _mm_cvtsi32_si128((int) (8 * (16 - len)));
        return _mm_unpacklo_epi64(_mm_cvtsi64_si128(first), _mm_srl_epi64(_mm_cvtsi64_si128(last), shift));
    }
    uint8_t buf[BLOCK_SIZE] = { 0 };
    memcpy(buf, src, len);
    return SIMD_LOAD(buf);
}

HIAE_TAIL_INLINE void
hiae_aesni_store_partial(uint8_t *dst, DATA128b word, unsigned len)
{
    if (len >= 8) {
        static const uint8_t lanes[24] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
        DATA128b suffix = _mm_shuffle_epi8(word, SIMD_LOAD(lanes + (len - 8)));
        int64_t first = _mm_cvtsi128_si64(word), last = _mm_cvtsi128_si64(suffix);
        memcpy(dst, &first, sizeof first);
        memcpy(dst + (len - 8), &last, sizeof last);
    } else {
        uint8_t buf[BLOCK_SIZE];
        SIMD_STORE(buf, word);
        memcpy(dst, buf, len);
    }
}
#endif

#include "HiAE_short_blocks.h"

static void
hiae_core_enc_partial(const DATA128b *state, uint8_t *ci, const uint8_t *mi, size_t size)
{
    DATA128b M, C;
    uint8_t  buf[BLOCK_SIZE];
    memcpy(buf, mi, size);
    memset(buf + size, 0, BLOCK_SIZE - size);
    M = SIMD_LOAD(buf);
    C = AESENC(SIMD_XOR(state[P_0], state[P_1]), M);
    C = SIMD_XOR(C, TAP(state[P_7]));
    SIMD_STORE(buf, C);
    memcpy(ci, buf, size);
}

static void
hiae_core_dec_partial(const DATA128b *state, uint8_t *mi, const uint8_t *ci, size_t size)
{
    DATA128b tmp[1], C;
    uint8_t  buf[BLOCK_SIZE] = { 0 };
    memcpy(buf, ci, size);
    C = SIMD_LOAD(buf);
    KEYSTREAM_BLOCK(C, 0);
    SIMD_STORE(buf, C);
    memcpy(mi, buf, size);
}

#endif /* HIAE_X86_COMMON_H */
