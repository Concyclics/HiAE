/*
 * Rocca (original design, ToSC 2021) for the HiAE benchmark, see rocca.h and README.md.
 *
 * The state update, initialization, keystream and finalization follow the paper's Appendix C
 * reference implementation line by line:
 *
 *   update(X0, X1):  S'7 = S6 ^ S0         S'6 = AESR(S5, S4)    S'5 = AESR(S4, S3)
 *                    S'4 = S3 ^ X1         S'3 = AESR(S2, S1)    S'2 = S1 ^ S6
 *                    S'1 = AESR(S0, S7)    S'0 = S7 ^ X0
 *   AESR(x, k) = MixColumns(ShiftRows(SubBytes(x))) ^ k   (_mm_aesenc_si128)
 *   init:   S = (K1, N, Z0, Z1, N ^ K1, 0, K0, 0), then 20 x update(Z0, Z1)
 *   block:  C0 = M0 ^ AESR(S1, S5),  C1 = M1 ^ AESR(S0 ^ S4, S2),  update(M0, M1)
 *   final:  20 x update(|AD| in bits, |M| in bits) (64-bit little-endian in 128-bit words),
 *           tag = S0 ^ S1 ^ ... ^ S7
 *
 * The appendix code handles whole 32-byte blocks only. A partial final block is zero-padded, and
 * decryption absorbs the plaintext with its padding cleared, as in the Rocca-S reference code of
 * the same designers (baselines/rocca-s). The same code shape as that reference (state copied to
 * locals per call, macro-expanded rounds) keeps the two baselines comparable.
 */
#include <string.h>

#if defined(__AES__)
#include <immintrin.h>
typedef __m128i blk;
#define load(p)     _mm_loadu_si128((const __m128i *)(p))
#define store(p, a) _mm_storeu_si128((__m128i *)(p), (a))
#define xor(a, b)   _mm_xor_si128((a), (b))
#define and(a, b)   _mm_and_si128((a), (b))
#define enc(a, k)   _mm_aesenc_si128((a), (k))
#define zero()      _mm_setzero_si128()
#define ROCCAV1_PATH "AES-NI"
#elif defined(__ARM_NEON) && (defined(__ARM_FEATURE_AES) || defined(__ARM_FEATURE_CRYPTO))
#include <arm_neon.h>
typedef uint8x16_t blk;
#define load(p)     vld1q_u8((const uint8_t *)(p))
#define store(p, a) vst1q_u8((uint8_t *)(p), (a))
#define xor(a, b)   veorq_u8((a), (b))
#define and(a, b)   vandq_u8((a), (b))
/* AESE adds its key before SubBytes: with a zero key, AESMC(AESE(a, 0)) ^ k = aesenc(a, k) */
#define enc(a, k)   veorq_u8(vaesmcq_u8(vaeseq_u8((a), vdupq_n_u8(0))), (k))
#define zero()      vdupq_n_u8(0)
#define ROCCAV1_PATH "NEON AES"
#else
#error "Rocca baseline needs x86-64 AES-NI or ARM64 AES (the benchmark builds with them)"
#endif

#include "rocca.h"

const char *roccav1_code_path(void);
const char *roccav1_code_path(void) { return "reference code (ToSC 2021 Appendix C), " ROCCAV1_PATH; }

/* Z0 = 428a2f98d728ae22 7137449123ef65cd, Z1 = b5c0fbcfec4d3b2f e9b5dba58189dbbc as 128-bit
 * little-endian words (_mm_set_epi32 in the appendix): bytes in memory order. */
static const uint8_t Z0[16] = {0xcd, 0x65, 0xef, 0x23, 0x91, 0x44, 0x37, 0x71,
                               0x22, 0xae, 0x28, 0xd7, 0x98, 0x2f, 0x8a, 0x42};
static const uint8_t Z1[16] = {0xbc, 0xdb, 0x89, 0x81, 0xa5, 0xdb, 0xb5, 0xe9,
                               0x2f, 0x3b, 0x4d, 0xec, 0xcf, 0xfb, 0xc0, 0xb5};

#define S_NUM     ROCCAV1_STATE_NUM
#define BLK       ROCCAV1_MSG_BLOCK_SIZE
#define INIT_LOOP 20
#define TAG_LOOP  20

#define LOCALS blk S[S_NUM], M[2], tmp6, tmp7

#define UPDATE_STATE(X0, X1) \
  tmp7 = S[7];               \
  tmp6 = S[6];               \
  S[7] = xor(S[6], S[0]);    \
  S[6] = enc(S[5], S[4]);    \
  S[5] = enc(S[4], S[3]);    \
  S[4] = xor(S[3], (X1));    \
  S[3] = enc(S[2], S[1]);    \
  S[2] = xor(S[1], tmp6);    \
  S[1] = enc(S[0], tmp7);    \
  S[0] = xor(tmp7, (X0));

/* keystream of the current block */
#define STREAM0 enc(S[1], S[5])
#define STREAM1 enc(xor(S[0], S[4]), S[2])

#define COPY_TO_LOCAL(ctx) \
  for (int i_ = 0; i_ < S_NUM; i_++) S[i_] = load((ctx)->state[i_]);
#define COPY_FROM_LOCAL(ctx) \
  for (int i_ = 0; i_ < S_NUM; i_++) store((ctx)->state[i_], S[i_]);

void roccav1_init(roccav1_context *ctx, const uint8_t *key, const uint8_t *iv) {
  LOCALS;
  S[0] = load(key + 16);
  S[1] = load(iv);
  S[2] = load(Z0);
  S[3] = load(Z1);
  S[4] = xor(S[1], S[0]);
  S[5] = zero();
  S[6] = load(key);
  S[7] = zero();
  M[0] = S[2];
  M[1] = S[3];
  for (int i = 0; i < INIT_LOOP; i++) {
    UPDATE_STATE(M[0], M[1])
  }
  COPY_FROM_LOCAL(ctx);
  ctx->size_ad = 0;
  ctx->size_m = 0;
}

void roccav1_add_ad(roccav1_context *ctx, const uint8_t *in, size_t size) {
  LOCALS;
  COPY_TO_LOCAL(ctx);
  size_t i = 0;
  for (; i + BLK <= size; i += BLK) {
    M[0] = load(in + i);
    M[1] = load(in + i + 16);
    UPDATE_STATE(M[0], M[1])
  }
  if (i < size) {
    uint8_t buf[BLK] = {0};
    memcpy(buf, in + i, size - i);
    M[0] = load(buf);
    M[1] = load(buf + 16);
    UPDATE_STATE(M[0], M[1])
  }
  COPY_FROM_LOCAL(ctx);
  ctx->size_ad += size;
}

void roccav1_encrypt(roccav1_context *ctx, uint8_t *out, const uint8_t *in, size_t size) {
  LOCALS;
  blk C0, C1;
  COPY_TO_LOCAL(ctx);
  size_t i = 0;
  for (; i + BLK <= size; i += BLK) {
    M[0] = load(in + i);
    M[1] = load(in + i + 16);
    C0 = xor(M[0], STREAM0);
    C1 = xor(M[1], STREAM1);
    store(out + i, C0);
    store(out + i + 16, C1);
    UPDATE_STATE(M[0], M[1])
  }
  if (i < size) {
    uint8_t buf[BLK] = {0};
    memcpy(buf, in + i, size - i);
    M[0] = load(buf);
    M[1] = load(buf + 16);
    store(buf, xor(M[0], STREAM0));
    store(buf + 16, xor(M[1], STREAM1));
    memcpy(out + i, buf, size - i);
    UPDATE_STATE(M[0], M[1])
  }
  COPY_FROM_LOCAL(ctx);
  ctx->size_m += size;
}

void roccav1_decrypt(roccav1_context *ctx, uint8_t *out, const uint8_t *in, size_t size) {
  LOCALS;
  COPY_TO_LOCAL(ctx);
  size_t i = 0;
  for (; i + BLK <= size; i += BLK) {
    M[0] = xor(load(in + i), STREAM0);
    M[1] = xor(load(in + i + 16), STREAM1);
    store(out + i, M[0]);
    store(out + i + 16, M[1]);
    UPDATE_STATE(M[0], M[1])
  }
  if (i < size) {
    uint8_t buf[BLK] = {0}, msk[BLK] = {0};
    memcpy(buf, in + i, size - i);
    memset(msk, 0xff, size - i);
    M[0] = and(xor(load(buf), STREAM0), load(msk));
    M[1] = and(xor(load(buf + 16), STREAM1), load(msk + 16));
    store(buf, M[0]);
    store(buf + 16, M[1]);
    memcpy(out + i, buf, size - i);
    UPDATE_STATE(M[0], M[1])
  }
  COPY_FROM_LOCAL(ctx);
  ctx->size_m += size;
}

static void le64_block(uint8_t out[16], uint64_t bits) {
  for (int i = 0; i < 8; i++) out[i] = (uint8_t)(bits >> (8 * i));
  memset(out + 8, 0, 8);
}

void roccav1_tag(roccav1_context *ctx, uint8_t *tag) {
  LOCALS;
  uint8_t la[16], lm[16];
  COPY_TO_LOCAL(ctx);
  le64_block(la, (uint64_t)ctx->size_ad << 3);
  le64_block(lm, (uint64_t)ctx->size_m << 3);
  M[0] = load(la);
  M[1] = load(lm);
  for (int i = 0; i < TAG_LOOP; i++) {
    UPDATE_STATE(M[0], M[1])
  }
  blk t = S[0];
  for (int i = 1; i < S_NUM; i++) t = xor(t, S[i]);
  store(tag, t);
}
