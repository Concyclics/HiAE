/*
 * AArch64 NEON + AES backend body, shared by HiAE_arm.c (HIAE_NEON_EOR3 = 0)
 * and HiAE_arm_sha3.c (HIAE_NEON_EOR3 = 1, three-way XOR with FEAT_SHA3).
 *
 * Include after the backend's target pragma. Based on the libhiae ARM
 * implementations (MIT, see licenses/libhiae-LICENSE), with the ROTL40 tap
 * as one TBL per block.
 */
#ifndef HIAE_NEON_H
#define HIAE_NEON_H

#include <arm_neon.h>

#if defined(_MSC_VER) && !defined(__clang__)
#    include <intrin.h>
#    define PREFETCH_READ(addr)  __prefetch((const void *) (addr))
#    define PREFETCH_WRITE(addr) __prefetch((const void *) (addr))
#else
#    define PREFETCH_READ(addr)  __builtin_prefetch((addr), 0, 0)
#    define PREFETCH_WRITE(addr) __builtin_prefetch((addr), 1, 0)
#endif
/* Prefetch distance in bytes, for 64-128 byte cache lines. */
#define PREFETCH_DISTANCE 128

typedef uint8x16_t DATA128b;

#define SIMD_LOAD(x)       vld1q_u8(x)
#define SIMD_STORE(dst, x) vst1q_u8(dst, x)
#define SIMD_XOR(a, b)     veorq_u8(a, b)
#define SIMD_AND(a, b)     vandq_u8(a, b)
#define SIMD_ZERO_128()    vmovq_n_u8(0)
/* XAESL(x, y) = AESL(x ^ y): AESE adds the round key before SubBytes. */
#define XAESL(x, y) vaesmcq_u8(vaeseq_u8(x, y))
#ifdef HIAE_NEON_ZERO
#    define AESL(x) XAESL(HIAE_NEON_ZERO(), x)
#else
#    define AESL(x) XAESL(x, SIMD_ZERO_128())
#endif
#if HIAE_NEON_EOR3
#    define SIMD_XOR3(a, b, c) veor3q_u8(a, b, c)
#else
#    define SIMD_XOR3(a, b, c) SIMD_XOR(SIMD_XOR(a, b), c)
#endif

static const uint8_t TAP_IDX[16] = { HIAE_TAP_IDX_BYTES };
#define TAP(x) vqtbl1q_u8((x), vld1q_u8(TAP_IDX))

static inline void
update_state_offset(DATA128b *state, DATA128b M, int offset)
{
    DATA128b t = XAESL(state[(P_0 + offset) % STATE], state[(P_1 + offset) % STATE]);
    t                             = SIMD_XOR(t, M);
    state[(0 + offset) % STATE]   = SIMD_XOR(t, AESL(state[(P_4 + offset) % STATE]));
    state[(I_1 + offset) % STATE] = SIMD_XOR(state[(I_1 + offset) % STATE], M);
    state[(I_2 + offset) % STATE] = SIMD_XOR(state[(I_2 + offset) % STATE], M);
}

static inline DATA128b
keystream_block(const DATA128b *state, DATA128b M, int offset)
{
    DATA128b t = XAESL(state[(P_0 + offset) % STATE], state[(P_1 + offset) % STATE]);
    return SIMD_XOR3(t, M, TAP(state[(P_7 + offset) % STATE]));
}

static inline DATA128b
enc_offset(DATA128b *state, DATA128b M, int offset)
{
    DATA128b C = XAESL(state[(P_0 + offset) % STATE], state[(P_1 + offset) % STATE]);
    C                             = SIMD_XOR(C, M);
    state[(0 + offset) % STATE]   = SIMD_XOR(C, AESL(state[(P_4 + offset) % STATE]));
    C                             = SIMD_XOR(C, TAP(state[(P_7 + offset) % STATE]));
    state[(I_1 + offset) % STATE] = SIMD_XOR(state[(I_1 + offset) % STATE], M);
    state[(I_2 + offset) % STATE] = SIMD_XOR(state[(I_2 + offset) % STATE], M);
    return C;
}

static inline DATA128b
dec_offset(DATA128b *state, DATA128b C, int offset)
{
    DATA128b t = XAESL(state[(P_0 + offset) % STATE], state[(P_1 + offset) % STATE]);
    DATA128b M = SIMD_XOR(TAP(state[(P_7 + offset) % STATE]), C);
#if HIAE_NEON_EOR3
    state[(0 + offset) % STATE] = SIMD_XOR(M, AESL(state[(P_4 + offset) % STATE]));
#else
    /* Not AESL(): with GCC, a fresh zero makes this loop slower on Neoverse N1. */
    state[(0 + offset) % STATE] =
        SIMD_XOR(M, XAESL(state[(P_4 + offset) % STATE], SIMD_ZERO_128()));
#endif
    M                             = SIMD_XOR(M, t);
    state[(I_1 + offset) % STATE] = SIMD_XOR(state[(I_1 + offset) % STATE], M);
    state[(I_2 + offset) % STATE] = SIMD_XOR(state[(I_2 + offset) % STATE], M);
    return M;
}

static inline void
state_shift(DATA128b *state)
{
    DATA128b t = state[0];
    for (int k = 0; k < STATE - 1; k++) {
        state[k] = state[k + 1];
    }
    state[STATE - 1] = t;
}

#define HIAE_NEON_REP16(X) \
    X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7) X(8) X(9) X(10) X(11) X(12) X(13) X(14) X(15)

static inline void
init_update(DATA128b *state, DATA128b c0, DATA128b c1)
{
#define HIAE_NEON_INIT2(k) \
    if ((k) % 2 == 0) {    \
        update_state_offset(state, c0, k); \
    } else {               \
        update_state_offset(state, c1, k); \
    }
    HIAE_NEON_REP16(HIAE_NEON_INIT2)
#undef HIAE_NEON_INIT2
}

static inline void
ad_chunk(DATA128b *state, const uint8_t *ad)
{
    DATA128b M[STATE];
    PREFETCH_READ(ad + UNROLL_BLOCK_SIZE);
    PREFETCH_READ(ad + UNROLL_BLOCK_SIZE + 128);
#define HIAE_NEON_LD(k)  M[k] = SIMD_LOAD(ad + BLOCK_SIZE * (k));
#define HIAE_NEON_UPD(k) update_state_offset(state, M[k], k);
    HIAE_NEON_REP16(HIAE_NEON_LD)
    HIAE_NEON_REP16(HIAE_NEON_UPD)
#undef HIAE_NEON_LD
#undef HIAE_NEON_UPD
}

static inline void
encrypt_chunk(DATA128b *state, const uint8_t *mi, uint8_t *ci)
{
    DATA128b M[STATE], C[STATE];
    PREFETCH_READ(mi + PREFETCH_DISTANCE);
    PREFETCH_WRITE(ci + PREFETCH_DISTANCE);
#define HIAE_NEON_LD(k)  M[k] = SIMD_LOAD(mi + BLOCK_SIZE * (k));
#define HIAE_NEON_ENC(k) C[k] = enc_offset(state, M[k], k);
#define HIAE_NEON_ST(k)  SIMD_STORE(ci + BLOCK_SIZE * (k), C[k]);
    HIAE_NEON_REP16(HIAE_NEON_LD)
    HIAE_NEON_REP16(HIAE_NEON_ENC)
    HIAE_NEON_REP16(HIAE_NEON_ST)
#undef HIAE_NEON_LD
#undef HIAE_NEON_ENC
#undef HIAE_NEON_ST
}

static inline void
decrypt_chunk(DATA128b *state, const uint8_t *ci, uint8_t *mi)
{
    DATA128b M[STATE], C[STATE];
    PREFETCH_READ(ci + PREFETCH_DISTANCE);
    PREFETCH_WRITE(mi + PREFETCH_DISTANCE);
#define HIAE_NEON_LD(k)  C[k] = SIMD_LOAD(ci + BLOCK_SIZE * (k));
#define HIAE_NEON_DEC(k) M[k] = dec_offset(state, C[k], k);
#define HIAE_NEON_ST(k)  SIMD_STORE(mi + BLOCK_SIZE * (k), M[k]);
    HIAE_NEON_REP16(HIAE_NEON_LD)
    HIAE_NEON_REP16(HIAE_NEON_DEC)
    HIAE_NEON_REP16(HIAE_NEON_ST)
#undef HIAE_NEON_LD
#undef HIAE_NEON_DEC
#undef HIAE_NEON_ST
}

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

    init_update(state, k0, k1);
    init_update(state, k0, k1);
}

static void
hiae_core_absorb(DATA128b *state, const uint8_t *ad, size_t len)
{
    size_t i      = 0;
    size_t prefix = len - len % UNROLL_BLOCK_SIZE;

    for (; i < prefix; i += UNROLL_BLOCK_SIZE) {
        ad_chunk(state, ad + i);
    }
    size_t pad = len % BLOCK_SIZE;
    len -= pad;
    for (; i < len; i += BLOCK_SIZE) {
        update_state_offset(state, SIMD_LOAD(ad + i), 0);
        state_shift(state);
    }
    if (pad != 0) {
        uint8_t buf[BLOCK_SIZE] = { 0 };
        memcpy(buf, ad + len, pad);
        update_state_offset(state, SIMD_LOAD(buf), 0);
        state_shift(state);
    }
}

static void
hiae_core_finalize(DATA128b *state, uint64_t ad_len, uint64_t msg_len, uint8_t *tag)
{
    uint8_t lens[BLOCK_SIZE];
    hiae_length_block(lens, ad_len, msg_len);
    DATA128b temp = SIMD_LOAD(lens);
    init_update(state, temp, temp);
    init_update(state, temp, temp);

    DATA128b acc0 = SIMD_XOR3(state[0], state[1], state[2]);
    DATA128b acc1 = SIMD_XOR3(state[3], state[4], state[5]);
    DATA128b acc2 = SIMD_XOR3(state[6], state[7], state[8]);
    DATA128b acc3 = SIMD_XOR3(state[9], state[10], state[11]);
    DATA128b acc4 = SIMD_XOR3(state[12], state[13], state[14]);
    DATA128b acc  = SIMD_XOR3(acc0, acc1, acc2);
    acc           = SIMD_XOR3(acc, acc3, acc4);
    SIMD_STORE(tag, SIMD_XOR(acc, state[15]));
}

static void
hiae_core_enc(DATA128b *state, uint8_t *ci, const uint8_t *mi, size_t size)
{
    size_t rest   = size % UNROLL_BLOCK_SIZE;
    size_t prefix = size - rest;

    for (size_t i = 0; i < prefix; i += UNROLL_BLOCK_SIZE) {
        encrypt_chunk(state, mi + i, ci + i);
    }
    size_t pad = rest % BLOCK_SIZE;
    rest -= pad;
    for (size_t i = prefix; i < prefix + rest; i += BLOCK_SIZE) {
        DATA128b C = enc_offset(state, SIMD_LOAD(mi + i), 0);
        state_shift(state);
        SIMD_STORE(ci + i, C);
    }
    if (pad != 0) {
        uint8_t buf[BLOCK_SIZE] = { 0 };
        memcpy(buf, mi + prefix + rest, pad);
        DATA128b C = enc_offset(state, SIMD_LOAD(buf), 0);
        state_shift(state);
        SIMD_STORE(buf, C);
        memcpy(ci + prefix + rest, buf, pad);
    }
}

static void
hiae_core_dec(DATA128b *state, uint8_t *mi, const uint8_t *ci, size_t size)
{
    size_t rest   = size % UNROLL_BLOCK_SIZE;
    size_t prefix = size - rest;

    for (size_t i = 0; i < prefix; i += UNROLL_BLOCK_SIZE) {
        decrypt_chunk(state, ci + i, mi + i);
    }
    size_t pad = rest % BLOCK_SIZE;
    rest -= pad;
    for (size_t i = prefix; i < prefix + rest; i += BLOCK_SIZE) {
        DATA128b M = dec_offset(state, SIMD_LOAD(ci + i), 0);
        state_shift(state);
        SIMD_STORE(mi + i, M);
    }
    if (pad != 0) {
        uint8_t buf[BLOCK_SIZE] = { 0 };
        uint8_t mask[BLOCK_SIZE];
        memcpy(buf, ci + prefix + rest, pad);
        memset(mask, 0xff, pad);
        memset(mask + pad, 0x00, BLOCK_SIZE - pad);
        DATA128b M = keystream_block(state, SIMD_LOAD(buf), 0);
        M          = SIMD_AND(M, SIMD_LOAD(mask));
        update_state_offset(state, M, 0);
        state_shift(state);
        SIMD_STORE(buf, M);
        memcpy(mi + prefix + rest, buf, pad);
    }
}

static void
hiae_core_enc_partial(const DATA128b *state, uint8_t *ci, const uint8_t *mi, size_t size)
{
    uint8_t buf[BLOCK_SIZE] = { 0 };
    memcpy(buf, mi, size);
    SIMD_STORE(buf, keystream_block(state, SIMD_LOAD(buf), 0));
    memcpy(ci, buf, size);
}

static void
hiae_core_dec_partial(const DATA128b *state, uint8_t *mi, const uint8_t *ci, size_t size)
{
    uint8_t buf[BLOCK_SIZE] = { 0 };
    memcpy(buf, ci, size);
    SIMD_STORE(buf, keystream_block(state, SIMD_LOAD(buf), 0));
    memcpy(mi, buf, size);
}

#endif /* HIAE_NEON_H */
