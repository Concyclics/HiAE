/*
 * SIMD tails for the AES-NI, VAES and Arm crypto backends. The caller
 * supplies the per-round operations; the mode and round offsets are
 * compile-time constants after inlining. The length is public.
 */
#ifndef HIAE_SHORT_BLOCKS_H
#define HIAE_SHORT_BLOCKS_H

enum hiae_tail_mode { HIAE_AD, HIAE_ENC, HIAE_DEC };

/* Each caller supplies 1, 2, 3 or 4. Restore the public state order once
 * per group, including before a partial block or the next API call. */
HIAE_TAIL_INLINE void
hiae_rotate_words(DATA128b *state, unsigned count)
{
#ifdef HIAE_X86_INLINE
    /* Keep the 16-byte state words visible to the register allocator.
     * GCC otherwise lowers the overlapping shift to an external memmove. */
    DATA128b head[4] = { state[0], state[1], state[2], state[3] };
#    define HIAE_ROTATE_SLOT(k) \
        state[k] = (k) + count < STATE ? state[(k) + count] : head[(k) + count - STATE];
    HIAE_REP16(HIAE_ROTATE_SLOT)
#    undef HIAE_ROTATE_SLOT
#else
    DATA128b head[4];
    memcpy(head, state, count * sizeof *state);
    for (unsigned i = 0; i < STATE - count; i++)
        state[i] = state[i + count];
    memcpy(state + STATE - count, head, count * sizeof *state);
#endif
}

HIAE_TAIL_INLINE void
hiae_tail_word(DATA128b *state, const uint8_t *src, uint8_t *dst, unsigned offset,
               enum hiae_tail_mode mode)
{
    DATA128b word = SIMD_LOAD(src + BLOCK_SIZE * offset);
    if (mode == HIAE_AD) {
        hiae_tail_absorb_word(state, word, offset);
    } else {
        DATA128b out = mode == HIAE_ENC ? hiae_tail_enc_word(state, word, offset)
                                        : hiae_tail_dec_word(state, word, offset);
        SIMD_STORE(dst + BLOCK_SIZE * offset, out);
    }
}

HIAE_TAIL_INLINE void
hiae_short_blocks(DATA128b *state, uint8_t *dst, const uint8_t *src, size_t len,
                  enum hiae_tail_mode mode)
{
    while (len >= 4 * BLOCK_SIZE) {
        hiae_tail_word(state, src, dst, 0, mode);
        hiae_tail_word(state, src, dst, 1, mode);
        hiae_tail_word(state, src, dst, 2, mode);
        hiae_tail_word(state, src, dst, 3, mode);
        hiae_rotate_words(state, 4);
        src += 4 * BLOCK_SIZE;
        if (mode != HIAE_AD)
            dst += 4 * BLOCK_SIZE;
        len -= 4 * BLOCK_SIZE;
    }
    unsigned blocks = (unsigned) len / BLOCK_SIZE;
    if (blocks != 0) {
        hiae_tail_word(state, src, dst, 0, mode);
        if (blocks >= 2)
            hiae_tail_word(state, src, dst, 1, mode);
        if (blocks == 3) {
            hiae_tail_word(state, src, dst, 2, mode);
            hiae_rotate_words(state, 3);
        } else if (blocks == 2) {
            hiae_rotate_words(state, 2);
        } else {
            hiae_rotate_words(state, 1);
        }
    }

    unsigned pad = (unsigned) len % BLOCK_SIZE;
    if (pad == 0)
        return;
    src += blocks * BLOCK_SIZE;
    /* Load and store exactly pad bytes, also at a page boundary. */
#ifdef HIAE_VAES_MASKED_TAIL
    __mmask16 mask = (__mmask16) ((1U << pad) - 1);
    DATA128b word = _mm_maskz_loadu_epi8(mask, src);
#elif defined(HIAE_X86_INLINE)
    DATA128b word = hiae_aesni_load_partial(src, pad);
#else
    uint8_t buf[BLOCK_SIZE] = { 0 };
    memcpy(buf, src, pad);
    DATA128b word = SIMD_LOAD(buf);
#endif
    if (mode == HIAE_AD) {
        hiae_tail_absorb_word(state, word, 0);
    } else {
        if (mode == HIAE_DEC) {
            word = hiae_tail_keystream(state, word);
            /* Unused ciphertext bytes cannot contribute to the new state. */
#ifdef HIAE_VAES_MASKED_TAIL
            word = _mm_maskz_mov_epi8(mask, word);
#elif defined(HIAE_X86_INLINE)
            /* A public length selects pad low bytes from two adjacent runs. */
            static const uint8_t keep[2 * BLOCK_SIZE] = {
                255, 255, 255, 255, 255, 255, 255, 255,
                255, 255, 255, 255, 255, 255, 255, 255
            };
            word = SIMD_AND(word, SIMD_LOAD(keep + BLOCK_SIZE - pad));
#else
            SIMD_STORE(buf, word);
            memset(buf + pad, 0, BLOCK_SIZE - pad);
            word = SIMD_LOAD(buf);
#endif
            hiae_tail_absorb_word(state, word, 0);
        } else {
            word = hiae_tail_enc_word(state, word, 0);
        }
        dst += blocks * BLOCK_SIZE;
#ifdef HIAE_VAES_MASKED_TAIL
        _mm_mask_storeu_epi8(dst, mask, word);
#elif defined(HIAE_X86_INLINE)
        hiae_aesni_store_partial(dst, word, pad);
#else
        SIMD_STORE(buf, word);
        memcpy(dst, buf, pad);
#endif
    }
    hiae_rotate_words(state, 1);
}
#endif
