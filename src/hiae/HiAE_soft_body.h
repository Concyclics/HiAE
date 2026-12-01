/*
 * HiAE body for backends without AES instructions: the scalar Software
 * backend, SSSE3-VPERM and NEON-VPERM. From the libhiae software
 * implementation (MIT, see licenses/libhiae-LICENSE).
 *
 * The including file defines DATA128b and these primitives:
 *
 *   SIMD_LOAD(p) SIMD_STORE(p, x) SIMD_XOR(a, b) SIMD_AND(a, b) SIMD_ZERO_128()
 *   XAESL(x, y)     AESL(x ^ y), one AES round with a zero key
 *   AESL_NC(x)      AESL(x) ^ K, XAESL_NC(x, y) = AESL_NC(x ^ y), for a constant K
 *   AESL_C63()      K (zero when AESL_NC is the exact AESL)
 *   TAP(x)          the ROTL40 output tap
 *
 * When two AESL outputs are XORed the constant K cancels, so the state update
 * uses AESL_NC. Optionally: HIAE_SOFT_CHUNK_FN, the linkage of the 256-byte
 * bulk functions (default: out of line, so a 16-register target keeps the
 * state in memory instead of spilling it on every step), and
 * HIAE_SOFT_INIT_HOOK().
 */
#ifndef HIAE_SOFT_BODY_H
#define HIAE_SOFT_BODY_H

#ifndef HIAE_SOFT_CHUNK_FN
#    define HIAE_SOFT_CHUNK_FN static HIAE_NOINLINE void
#endif
#ifndef HIAE_SOFT_INIT_HOOK
#    define HIAE_SOFT_INIT_HOOK() ((void) 0)
#endif

static inline void
update_state_offset(DATA128b *state, DATA128b M, int offset)
{
    DATA128b t = XAESL_NC(state[(P_0 + offset) % STATE], state[(P_1 + offset) % STATE]);
    t                             = SIMD_XOR(t, M);
    state[(0 + offset) % STATE]   = SIMD_XOR(t, AESL_NC(state[(P_4 + offset) % STATE]));
    state[(I_1 + offset) % STATE] = SIMD_XOR(state[(I_1 + offset) % STATE], M);
    state[(I_2 + offset) % STATE] = SIMD_XOR(state[(I_2 + offset) % STATE], M);
}

static inline DATA128b
keystream_block(const DATA128b *state, DATA128b M, int offset)
{
    DATA128b t = XAESL(state[(P_0 + offset) % STATE], state[(P_1 + offset) % STATE]);
    return SIMD_XOR(SIMD_XOR(t, M), TAP(state[(P_7 + offset) % STATE]));
}

static inline DATA128b
enc_offset(DATA128b *state, DATA128b M, int offset)
{
    DATA128b C = XAESL_NC(state[(P_0 + offset) % STATE], state[(P_1 + offset) % STATE]);
    C                             = SIMD_XOR(C, M);
    state[(0 + offset) % STATE]   = SIMD_XOR(C, AESL_NC(state[(P_4 + offset) % STATE]));
    C                             = SIMD_XOR(SIMD_XOR(C, TAP(state[(P_7 + offset) % STATE])), AESL_C63());
    state[(I_1 + offset) % STATE] = SIMD_XOR(state[(I_1 + offset) % STATE], M);
    state[(I_2 + offset) % STATE] = SIMD_XOR(state[(I_2 + offset) % STATE], M);
    return C;
}

static inline DATA128b
dec_offset(DATA128b *state, DATA128b C, int offset)
{
    DATA128b t = XAESL_NC(state[(P_0 + offset) % STATE], state[(P_1 + offset) % STATE]);
    DATA128b M = SIMD_XOR(SIMD_XOR(TAP(state[(P_7 + offset) % STATE]), C), AESL_C63());
    state[(0 + offset) % STATE]   = SIMD_XOR(M, AESL_NC(state[(P_4 + offset) % STATE]));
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

HIAE_SOFT_CHUNK_FN
init_update(DATA128b *state, DATA128b c0, DATA128b c1)
{
    for (int k = 0; k < STATE; k += 2) {
        update_state_offset(state, c0, k);
        update_state_offset(state, c1, k + 1);
    }
}

HIAE_SOFT_CHUNK_FN
ad_chunk(DATA128b *state, const uint8_t *ad)
{
    for (int k = 0; k < STATE; k++) {
        update_state_offset(state, SIMD_LOAD(ad + BLOCK_SIZE * k), k);
    }
}

HIAE_SOFT_CHUNK_FN
encrypt_chunk(DATA128b *state, const uint8_t *mi, uint8_t *ci)
{
    for (int k = 0; k < STATE; k++) {
        DATA128b C = enc_offset(state, SIMD_LOAD(mi + BLOCK_SIZE * k), k);
        SIMD_STORE(ci + BLOCK_SIZE * k, C);
    }
}

HIAE_SOFT_CHUNK_FN
decrypt_chunk(DATA128b *state, const uint8_t *ci, uint8_t *mi)
{
    for (int k = 0; k < STATE; k++) {
        DATA128b M = dec_offset(state, SIMD_LOAD(ci + BLOCK_SIZE * k), k);
        SIMD_STORE(mi + BLOCK_SIZE * k, M);
    }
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
    HIAE_SOFT_INIT_HOOK();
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
    temp = state[0];
    for (size_t i = 1; i < STATE; ++i) {
        temp = SIMD_XOR(temp, state[i]);
    }
    SIMD_STORE(tag, temp);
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

#endif /* HIAE_SOFT_BODY_H */
