/*
 * Rocca (Sakamoto, Liu, Nakano, Kiyomoto, Isobe: "Rocca: An Efficient AES-based Encryption Scheme
 * for Beyond 5G", IACR ToSC 2021(2)), the original design with a 256-bit key, 128-bit nonce and
 * 128-bit tag. Written for the HiAE benchmark from the paper's Appendix C reference implementation
 * (state update, 20-round initialization and finalization, keystream) and checked against its
 * Appendix D test vectors; see README.md in this directory. Prefix roccav1_ avoids clashing with
 * the Rocca-S reference code, which uses rocca_*.
 */
#ifndef ROCCAV1_H
#define ROCCAV1_H

#include <stddef.h>
#include <stdint.h>

#define ROCCAV1_KEY_SIZE       32
#define ROCCAV1_IV_SIZE        16
#define ROCCAV1_MSG_BLOCK_SIZE 32
#define ROCCAV1_TAG_SIZE       16
#define ROCCAV1_STATE_NUM      8

typedef struct {
  uint8_t state[ROCCAV1_STATE_NUM][16];
  size_t size_ad; /* bytes of associated data absorbed */
  size_t size_m;  /* bytes of message processed */
} roccav1_context;

void roccav1_init(roccav1_context *ctx, const uint8_t *key, const uint8_t *iv);
/* One call per phase; a partial final block is zero-padded. */
void roccav1_add_ad(roccav1_context *ctx, const uint8_t *in, size_t size);
void roccav1_encrypt(roccav1_context *ctx, uint8_t *out, const uint8_t *in, size_t size);
void roccav1_decrypt(roccav1_context *ctx, uint8_t *out, const uint8_t *in, size_t size);
void roccav1_tag(roccav1_context *ctx, uint8_t *tag);

#endif
