/* Stand-in for <arm_neon.h> on x86-64, to run the NEON backends (src/hiae/HiAE_arm*.c)
 * on an x86 machine (logic check only; not the ARM compiler, not ARM timing).
 * Only the intrinsics those backends use. */
#ifndef NEONEMU_ARM_NEON_H
#define NEONEMU_ARM_NEON_H
#include <immintrin.h>
#include <stdint.h>

typedef uint8_t uint8x16_t __attribute__((vector_size(16)));
#define NEONEMU_FN static inline __attribute__((always_inline))

NEONEMU_FN uint8x16_t vld1q_u8(const uint8_t *p) { return (uint8x16_t)_mm_loadu_si128((const __m128i *)p); }
NEONEMU_FN void vst1q_u8(uint8_t *p, uint8x16_t v) { _mm_storeu_si128((__m128i *)p, (__m128i)v); }
NEONEMU_FN uint8x16_t veorq_u8(uint8x16_t a, uint8x16_t b) { return a ^ b; }
NEONEMU_FN uint8x16_t vandq_u8(uint8x16_t a, uint8x16_t b) { return a & b; }
NEONEMU_FN uint8x16_t vdupq_n_u8(uint8_t x) { return (uint8x16_t)_mm_set1_epi8((char)x); }
NEONEMU_FN uint8x16_t vmovq_n_u8(uint8_t x) { return (uint8x16_t)_mm_set1_epi8((char)x); }
/* AESE: SubBytes(ShiftRows(a ^ k)) = AESENCLAST(a ^ k, 0) */
NEONEMU_FN uint8x16_t vaeseq_u8(uint8x16_t a, uint8x16_t k) {
  return (uint8x16_t)_mm_aesenclast_si128((__m128i)(a ^ k), _mm_setzero_si128());
}
/* AESMC: MixColumns; MixColumns^4 = identity, so MixColumns = InvMixColumns^3 */
NEONEMU_FN uint8x16_t vaesmcq_u8(uint8x16_t a) {
  __m128i x = _mm_aesimc_si128((__m128i)a);
  x = _mm_aesimc_si128(x);
  return (uint8x16_t)_mm_aesimc_si128(x);
}
/* TBL: out[j] = idx[j] < 16 ? t[idx[j]] : 0 */
NEONEMU_FN uint8x16_t vqtbl1q_u8(uint8x16_t t, uint8x16_t idx) {
  __m128i i = (__m128i)idx;
  __m128i in_range = _mm_cmpeq_epi8(_mm_min_epu8(i, _mm_set1_epi8(15)), i);
  return (uint8x16_t)_mm_and_si128(_mm_shuffle_epi8((__m128i)t, i), in_range);
}
/* USHR #4 on bytes (the only shift NEON-VPERM uses) */
#define vshrq_n_u8(a, n) ((uint8x16_t)((a) >> (n)))
/* EOR3 (FEAT_SHA3): three-way XOR */
NEONEMU_FN uint8x16_t veor3q_u8(uint8x16_t a, uint8x16_t b, uint8x16_t c) { return a ^ b ^ c; }
#endif
