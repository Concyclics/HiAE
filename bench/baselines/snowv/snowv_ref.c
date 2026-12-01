/*
 * SNOW-V and SNOW-V-GCM for the HiAE benchmark where Intel IPSec MB is not available (ARM64, or
 * x86-64 without the library). Same entry points as baselines/snowv.c (bench_snowv_*).
 *
 * Specification: Ekdahl, Johansson, Maximov, Yang, "A new SNOW stream cipher called SNOW-V",
 * IACR ToSC 2019(3). The code follows the paper's reference implementation, vectorized the usual
 * way:
 *   - LFSR A and B, sixteen 16-bit cells each, as two 128-bit halves (cells 0-7, 8-15). One
 *     keystream step clocks each LFSR eight times; the eight new cells depend only on old cells, so
 *     they are computed in parallel:
 *       u = mul_x(a0..7, 0x990f) ^ a1..8 ^ mul_x_inv(a8..15, 0xcc87) ^ b0..7
 *       v = mul_x(b0..7, 0xc963) ^ b3..10 ^ mul_x_inv(b8..15, 0xe4b1) ^ a0..7
 *       (a0..15, b0..15) <- (a8..15 || u, b8..15 || v)
 *   - FSM: z = (T1 + R1) ^ R2 with T1 = b8..15 (32-bit lane additions); then
 *       R1 <- sigma((T2 ^ R3) + R2) with T2 = a0..7, R3 <- AESR(R2), R2 <- AESR(R1),
 *     AESR = one AES round with a zero round key, sigma a fixed byte permutation.
 *   - Key/IV setup: a0..7 = IV, a8..15 = K0, b0..7 = 0 (AEAD: "AlexEkd JingThom"), b8..15 = K1,
 *     R = 0; 16 steps with z XORed into a8..15, K0 into R1 after step 15 and K1 after step 16.
 *   - SNOW-V-GCM: the first two keystream blocks are the GHASH key H and the tag mask; the
 *     message uses the following blocks; tag = GHASH_H(AD, C) ^ mask (GCM length block).
 * GHASH uses carry-less multiplication (PCLMULQDQ / PMULL) with four-block aggregated reduction.
 * Checked against the IPSec MB v1.5 SNOW-V-GCM vectors and the paper's SNOW-V vector 1 by the
 * benchmark self test.
 */
#include "../others.h"

#include <stdio.h>
#include <string.h>

#if defined(__x86_64__) || defined(_M_X64)
#if defined(__clang__)
#pragma clang attribute push(__attribute__((target("aes,pclmul,ssse3,sse4.1"))), apply_to = function)
#elif defined(__GNUC__)
#pragma GCC target("aes,pclmul,ssse3,sse4.1")
#endif
#include <immintrin.h>
typedef __m128i v128;
#define LD(p)          _mm_loadu_si128((const __m128i *)(p))
#define ST(p, a)       _mm_storeu_si128((__m128i *)(p), (a))
#define XOR(a, b)      _mm_xor_si128((a), (b))
#define AND(a, b)      _mm_and_si128((a), (b))
#define ZERO()         _mm_setzero_si128()
#define ADD32(a, b)    _mm_add_epi32((a), (b))
#define SHL16(a, n)    _mm_slli_epi16((a), (n))
#define SHR16(a, n)    _mm_srli_epi16((a), (n))
#define SAR16(a, n)    _mm_srai_epi16((a), (n))
#define DUP16(c)       _mm_set1_epi16((short)(c))
#define ALIGNR(h, l, n) _mm_alignr_epi8((h), (l), (n)) /* bytes n..n+15 of l||h */
#define SHUF(a, idx)   _mm_shuffle_epi8((a), (idx))
#define AESR(a)        _mm_aesenc_si128((a), _mm_setzero_si128())
/* GHASH helpers in the SSE vocabulary of Intel's GCM white paper */
#define CLMUL(a, b, i) _mm_clmulepi64_si128((a), (b), (i))
#define SLL32(a, n)    _mm_slli_epi32((a), (n))
#define SRL32(a, n)    _mm_srli_epi32((a), (n))
#define BSL(a, n)      _mm_slli_si128((a), (n))
#define BSR(a, n)      _mm_srli_si128((a), (n))
#define OR(a, b)       _mm_or_si128((a), (b))
#define SNOWV_PATH     "AES-NI + PCLMULQDQ"
#elif defined(__aarch64__) && (defined(__ARM_FEATURE_AES) || defined(__ARM_FEATURE_CRYPTO))
#include <arm_neon.h>
typedef uint8x16_t v128;
#define LD(p)          vld1q_u8((const uint8_t *)(p))
#define ST(p, a)       vst1q_u8((uint8_t *)(p), (a))
#define XOR(a, b)      veorq_u8((a), (b))
#define AND(a, b)      vandq_u8((a), (b))
#define OR(a, b)       vorrq_u8((a), (b))
#define ZERO()         vdupq_n_u8(0)
#define ADD32(a, b)    vreinterpretq_u8_u32(vaddq_u32(vreinterpretq_u32_u8(a), vreinterpretq_u32_u8(b)))
#define SHL16(a, n)    vreinterpretq_u8_u16(vshlq_n_u16(vreinterpretq_u16_u8(a), (n)))
#define SHR16(a, n)    vreinterpretq_u8_u16(vshrq_n_u16(vreinterpretq_u16_u8(a), (n)))
#define SAR16(a, n)    vreinterpretq_u8_s16(vshrq_n_s16(vreinterpretq_s16_u8(a), (n)))
#define DUP16(c)       vreinterpretq_u8_u16(vdupq_n_u16((uint16_t)(c)))
#define ALIGNR(h, l, n) vextq_u8((l), (h), (n))
#define SHUF(a, idx)   vqtbl1q_u8((a), (idx))
#define AESR(a)        vaesmcq_u8(vaeseq_u8((a), vdupq_n_u8(0)))
static inline v128 snowv_clmul(v128 a, v128 b, int i) {
  poly64_t x = (poly64_t)vgetq_lane_u64(vreinterpretq_u64_u8(a), 0);
  poly64_t y = (poly64_t)vgetq_lane_u64(vreinterpretq_u64_u8(b), 0);
  if (i & 0x01) x = (poly64_t)vgetq_lane_u64(vreinterpretq_u64_u8(a), 1);
  if (i & 0x10) y = (poly64_t)vgetq_lane_u64(vreinterpretq_u64_u8(b), 1);
  return vreinterpretq_u8_p128(vmull_p64(x, y));
}
#define CLMUL(a, b, i) snowv_clmul((a), (b), (i))
#define SLL32(a, n)    vreinterpretq_u8_u32(vshlq_n_u32(vreinterpretq_u32_u8(a), (n)))
#define SRL32(a, n)    vreinterpretq_u8_u32(vshrq_n_u32(vreinterpretq_u32_u8(a), (n)))
#define BSL(a, n)      vextq_u8(vdupq_n_u8(0), (a), 16 - (n)) /* bytes move to higher addresses */
#define BSR(a, n)      vextq_u8((a), vdupq_n_u8(0), (n))
#define SNOWV_PATH     "NEON AES + PMULL"
#else
#error "the SNOW-V reference needs x86-64 AES-NI/PCLMULQDQ or ARM64 AES/PMULL"
#endif

/* ------------------------------------------------------------------------------------------------ */
/* SNOW-V core                                                                                      */

typedef struct {
  v128 a_lo, a_hi, b_lo, b_hi; /* LFSR cells 0-7 and 8-15 */
  v128 r1, r2, r3;             /* FSM registers */
} snowv_state;

static const uint8_t SIGMA[16] = {0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15};
/* "AlexEkd JingThom": b0..b7 in AEAD mode (0x6C41, 0x7865, ... as 16-bit little-endian cells) */
static const uint8_t AEAD_B[16] = {'A', 'l', 'e', 'x', 'E', 'k', 'd', ' ',
                                   'J', 'i', 'n', 'g', 'T', 'h', 'o', 'm'};

static inline v128 mul_x(v128 v, uint16_t c) { /* (v << 1) ^ (msb ? c : 0) per 16-bit cell */
  return XOR(SHL16(v, 1), AND(SAR16(v, 15), DUP16(c)));
}
static inline v128 mul_x_inv(v128 v, uint16_t d) { /* (v >> 1) ^ (lsb ? d : 0) */
  return XOR(SHR16(v, 1), AND(SAR16(SHL16(v, 15), 15), DUP16(d)));
}

/* One keystream block, then FSM and eight LFSR steps. */
static inline v128 snowv_step(snowv_state *s, v128 sigma) {
  v128 z = XOR(ADD32(s->b_hi, s->r1), s->r2);
  v128 r1 = s->r1;
  s->r1 = SHUF(ADD32(XOR(s->a_lo, s->r3), s->r2), sigma);
  s->r3 = AESR(s->r2);
  s->r2 = AESR(r1);
  v128 u = XOR(XOR(mul_x(s->a_lo, 0x990f), ALIGNR(s->a_hi, s->a_lo, 2)),
               XOR(mul_x_inv(s->a_hi, 0xcc87), s->b_lo));
  v128 v = XOR(XOR(mul_x(s->b_lo, 0xc963), ALIGNR(s->b_hi, s->b_lo, 6)),
               XOR(mul_x_inv(s->b_hi, 0xe4b1), s->a_lo));
  s->a_lo = s->a_hi;
  s->a_hi = u;
  s->b_lo = s->b_hi;
  s->b_hi = v;
  return z;
}

static void snowv_setup(snowv_state *s, const uint8_t *key, const uint8_t *iv, int aead) {
  v128 sigma = LD(SIGMA), k0 = LD(key), k1 = LD(key + 16);
  s->a_lo = LD(iv);
  s->a_hi = k0;
  s->b_lo = aead ? LD(AEAD_B) : ZERO();
  s->b_hi = k1;
  s->r1 = s->r2 = s->r3 = ZERO();
  for (int i = 0; i < 16; i++) {
    v128 z = snowv_step(s, sigma);
    s->a_hi = XOR(s->a_hi, z);
    if (i == 14) s->r1 = XOR(s->r1, k0);
    if (i == 15) s->r1 = XOR(s->r1, k1);
  }
}

/* XOR the keystream into len bytes (any length). */
static void snowv_xor(snowv_state *s, uint8_t *dst, const uint8_t *src, size_t len) {
  v128 sigma = LD(SIGMA);
  size_t i = 0;
  for (; i + 16 <= len; i += 16) ST(dst + i, XOR(LD(src + i), snowv_step(s, sigma)));
  if (i < len) {
    uint8_t buf[16] = {0};
    memcpy(buf, src + i, len - i);
    ST(buf, XOR(LD(buf), snowv_step(s, sigma)));
    memcpy(dst + i, buf, len - i);
  }
}

/* ------------------------------------------------------------------------------------------------ */
/* GHASH (GCM), byte-reflected operands as in Intel's carry-less multiplication white paper         */

static const uint8_t BSWAP[16] = {15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0};

typedef struct {
  v128 lo, hi;
} u256;

static inline u256 clmul256(v128 a, v128 b) {
  v128 t3 = CLMUL(a, b, 0x00), t4 = CLMUL(a, b, 0x10), t5 = CLMUL(a, b, 0x01), t6 = CLMUL(a, b, 0x11);
  t4 = XOR(t4, t5);
  u256 r = {XOR(t3, BSL(t4, 8)), XOR(t6, BSR(t4, 8))};
  return r;
}

/* Shift the 256-bit product left by one bit and reduce modulo x^128 + x^7 + x^2 + x + 1. */
static inline v128 ghash_reduce(u256 p) {
  v128 t3 = p.lo, t6 = p.hi;
  v128 t7 = SRL32(t3, 31), t8 = SRL32(t6, 31);
  t3 = SLL32(t3, 1);
  t6 = SLL32(t6, 1);
  v128 t9 = BSR(t7, 12);
  t8 = BSL(t8, 4);
  t7 = BSL(t7, 4);
  t3 = OR(t3, t7);
  t6 = OR(OR(t6, t8), t9);
  t7 = XOR(XOR(SLL32(t3, 31), SLL32(t3, 30)), SLL32(t3, 25));
  t8 = BSR(t7, 4);
  t7 = BSL(t7, 12);
  t3 = XOR(t3, t7);
  v128 t2 = XOR(XOR(SRL32(t3, 1), SRL32(t3, 2)), XOR(SRL32(t3, 7), t8));
  t3 = XOR(t3, t2);
  return XOR(t6, t3);
}

typedef struct {
  v128 h[4]; /* H^1 .. H^4, byte-reflected */
  v128 x;    /* accumulator, byte-reflected */
  v128 bswap;
} ghash_ctx;

static void ghash_init(ghash_ctx *g, v128 h_bytes) {
  g->bswap = LD(BSWAP);
  g->h[0] = SHUF(h_bytes, g->bswap);
  for (int i = 1; i < 4; i++) g->h[i] = ghash_reduce(clmul256(g->h[i - 1], g->h[0]));
  g->x = ZERO();
}

/* Absorb len bytes, zero-padding a partial final block. */
static void ghash_update(ghash_ctx *g, const uint8_t *p, size_t len) {
  size_t i = 0;
  for (; i + 64 <= len; i += 64) {
    v128 b0 = XOR(SHUF(LD(p + i), g->bswap), g->x);
    u256 s = clmul256(b0, g->h[3]), t;
    t = clmul256(SHUF(LD(p + i + 16), g->bswap), g->h[2]);
    s.lo = XOR(s.lo, t.lo), s.hi = XOR(s.hi, t.hi);
    t = clmul256(SHUF(LD(p + i + 32), g->bswap), g->h[1]);
    s.lo = XOR(s.lo, t.lo), s.hi = XOR(s.hi, t.hi);
    t = clmul256(SHUF(LD(p + i + 48), g->bswap), g->h[0]);
    s.lo = XOR(s.lo, t.lo), s.hi = XOR(s.hi, t.hi);
    g->x = ghash_reduce(s);
  }
  for (; i + 16 <= len; i += 16) g->x = ghash_reduce(clmul256(XOR(SHUF(LD(p + i), g->bswap), g->x), g->h[0]));
  if (i < len) {
    uint8_t buf[16] = {0};
    memcpy(buf, p + i, len - i);
    g->x = ghash_reduce(clmul256(XOR(SHUF(LD(buf), g->bswap), g->x), g->h[0]));
  }
}

static void ghash_final(ghash_ctx *g, size_t ad_len, size_t msg_len, v128 mask, uint8_t *tag) {
  uint8_t lens[16];
  uint64_t a = (uint64_t)ad_len * 8, c = (uint64_t)msg_len * 8;
  for (int i = 0; i < 8; i++) {
    lens[i] = (uint8_t)(a >> (56 - 8 * i));
    lens[8 + i] = (uint8_t)(c >> (56 - 8 * i));
  }
  ghash_update(g, lens, 16);
  ST(tag, XOR(SHUF(g->x, g->bswap), mask));
}

/* ------------------------------------------------------------------------------------------------ */
/* benchmark entry points                                                                           */

int bench_snowv_init(void) { return 0; }

const char *bench_snowv_code_path(void) {
  return "reference SIMD (ToSC 2019 SNOW-V / SNOW-V-GCM), " SNOWV_PATH;
}

int bench_snowv_encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *src, uint8_t *dst,
                        size_t len) {
  snowv_state s;
  snowv_setup(&s, key, iv, 0);
  snowv_xor(&s, dst, src, len);
  return 0;
}

/* AEAD setup: H and the tag mask from the first two keystream blocks. */
static void aead_begin(snowv_state *s, ghash_ctx *g, v128 *mask, const uint8_t *key,
                       const uint8_t *iv, const uint8_t *ad, size_t ad_len) {
  v128 sigma = LD(SIGMA);
  snowv_setup(s, key, iv, 1);
  v128 h = snowv_step(s, sigma);
  *mask = snowv_step(s, sigma);
  ghash_init(g, h);
  ghash_update(g, ad, ad_len);
}

int bench_snowv_AEAD_encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *src, uint8_t *dst,
                             size_t len, const uint8_t *ad, size_t ad_len, uint8_t *tag) {
  snowv_state s;
  ghash_ctx g;
  v128 mask;
  aead_begin(&s, &g, &mask, key, iv, ad, ad_len);
  snowv_xor(&s, dst, src, len);
  ghash_update(&g, dst, len);
  ghash_final(&g, ad_len, len, mask, tag);
  return 0;
}

int bench_snowv_AEAD_decrypt(const uint8_t *key, const uint8_t *iv, uint8_t *dst, const uint8_t *src,
                             size_t len, const uint8_t *ad, size_t ad_len, const uint8_t *expected) {
  snowv_state s;
  ghash_ctx g;
  v128 mask;
  uint8_t tag[16], diff = 0;
  aead_begin(&s, &g, &mask, key, iv, ad, ad_len);
  ghash_update(&g, src, len); /* before decryption: dst may equal src */
  snowv_xor(&s, dst, src, len);
  ghash_final(&g, ad_len, len, mask, tag);
  for (int i = 0; i < 16; i++) diff |= (uint8_t)(tag[i] ^ expected[i]);
  if (diff) {
    memset(dst, 0, len);
    return -1;
  }
  return 0;
}

int bench_snowv_verification(const uint8_t *key, const uint8_t *iv, const uint8_t *ad, size_t ad_len,
                             uint8_t *tag) {
  uint8_t empty = 0;
  return bench_snowv_AEAD_encrypt(key, iv, &empty, &empty, 0, ad, ad_len, tag);
}

#if (defined(__x86_64__) || defined(_M_X64)) && defined(__clang__)
#pragma clang attribute pop
#endif
