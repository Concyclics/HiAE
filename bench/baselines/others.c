/* Adapters for AEGIS-128L, AEGIS-256, Rocca-S and AES-256-GCM; see others.h (2026-11-02). */
#include "others.h"

#include <string.h>

#include "aegis.h"
#include "libaegis/src/common/cpu.h"
#include "rocca-s.h"
#include "rocca.h"
#if defined(BENCH_HAVE_OPENSSL)
#include <openssl/crypto.h>
#include <openssl/evp.h>
#endif

/* ---------------- AEGIS (libaegis, runtime dispatch) ---------------- */

static uint8_t empty_buf[1];

static const char *aegis_path(void) {
#if defined(__aarch64__) || defined(_M_ARM64)
  if (aegis_runtime_has_neon_sha3()) return "libaegis, NEON + AES + SHA3 (EOR3)";
  if (aegis_runtime_has_neon_aes()) return "libaegis, NEON + AES";
#endif
#if defined(__x86_64__) || defined(_M_AMD64)
  if (aegis_runtime_has_aesni() && aegis_runtime_has_avx()) return "libaegis, AES-NI";
#endif
  return "libaegis, software AES";
}

#define AEGIS_ADAPTER(P, A)                                                                        \
  int P##AEAD_encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *plain, uint8_t *cipher, \
                      size_t msg_len, const uint8_t *ad, size_t ad_len, uint8_t *tag) {            \
    return A##_encrypt_detached(cipher, tag, 16, plain, msg_len, ad, ad_len, iv, key);             \
  }                                                                                                \
  int P##AEAD_decrypt(const uint8_t *key, const uint8_t *iv, uint8_t *plain, const uint8_t *cipher, \
                      size_t msg_len, const uint8_t *ad, size_t ad_len,                            \
                      const uint8_t *expected_tag) {                                               \
    return A##_decrypt_detached(plain, cipher, msg_len, expected_tag, 16, ad, ad_len, iv, key) == 0 \
               ? 0                                                                                 \
               : -1;                                                                               \
  }                                                                                                \
  int P##encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *plain, uint8_t *cipher,      \
                 size_t msg_len) {                                                                 \
    A##_stream_xor(cipher, plain, msg_len, iv, key);                                               \
    return 0;                                                                                      \
  }                                                                                                \
  int P##verification(const uint8_t *key, const uint8_t *iv, const uint8_t *ad, size_t ad_len,     \
                      uint8_t *tag) {                                                              \
    return A##_encrypt_detached(empty_buf, tag, 16, empty_buf, 0, ad, ad_len, iv, key);            \
  }                                                                                                \
  const char *P##code_path(void) { return aegis_path(); }

AEGIS_ADAPTER(bench_aegis128l_, aegis128l)
AEGIS_ADAPTER(bench_aegis256_, aegis256)

/* ---------------- Rocca (ToSC 2021, baselines/rocca) ---------------- */

const char *roccav1_code_path(void);

int bench_rocca_AEAD_encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *plain,
                             uint8_t *cipher, size_t msg_len, const uint8_t *ad, size_t ad_len,
                             uint8_t *tag) {
  roccav1_context ctx;
  roccav1_init(&ctx, key, iv);
  roccav1_add_ad(&ctx, ad, ad_len);
  roccav1_encrypt(&ctx, cipher, plain, msg_len);
  roccav1_tag(&ctx, tag);
  return 0;
}

int bench_rocca_AEAD_decrypt(const uint8_t *key, const uint8_t *iv, uint8_t *plain,
                             const uint8_t *cipher, size_t msg_len, const uint8_t *ad,
                             size_t ad_len, const uint8_t *expected_tag) {
  roccav1_context ctx;
  uint8_t tag[ROCCAV1_TAG_SIZE], diff = 0;
  roccav1_init(&ctx, key, iv);
  roccav1_add_ad(&ctx, ad, ad_len);
  roccav1_decrypt(&ctx, plain, cipher, msg_len);
  roccav1_tag(&ctx, tag);
  for (int i = 0; i < ROCCAV1_TAG_SIZE; i++) diff |= (uint8_t)(tag[i] ^ expected_tag[i]);
  if (diff) {
    memset(plain, 0, msg_len);
    return -1;
  }
  return 0;
}

int bench_rocca_encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *plain,
                        uint8_t *cipher, size_t msg_len) {
  roccav1_context ctx;
  roccav1_init(&ctx, key, iv);
  roccav1_encrypt(&ctx, cipher, plain, msg_len);
  return 0;
}

int bench_rocca_decrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *cipher,
                        uint8_t *plain, size_t msg_len) {
  roccav1_context ctx;
  roccav1_init(&ctx, key, iv);
  roccav1_decrypt(&ctx, plain, cipher, msg_len);
  return 0;
}

int bench_rocca_verification(const uint8_t *key, const uint8_t *iv, const uint8_t *ad,
                             size_t ad_len, uint8_t *tag) {
  roccav1_context ctx;
  roccav1_init(&ctx, key, iv);
  roccav1_add_ad(&ctx, ad, ad_len);
  roccav1_tag(&ctx, tag);
  return 0;
}

const char *bench_rocca_code_path(void) { return roccav1_code_path(); }

/* ---------------- Rocca-S (reference code of the designers) ---------------- */

int bench_roccas_AEAD_encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *plain,
                              uint8_t *cipher, size_t msg_len, const uint8_t *ad, size_t ad_len,
                              uint8_t *tag) {
  rocca_context ctx;
  rocca_init(&ctx, key, iv);
  rocca_add_ad(&ctx, ad, ad_len);
  rocca_encrypt(&ctx, cipher, plain, msg_len);
  rocca_tag(&ctx, tag);
  return 0;
}

int bench_roccas_AEAD_decrypt(const uint8_t *key, const uint8_t *iv, uint8_t *plain,
                              const uint8_t *cipher, size_t msg_len, const uint8_t *ad,
                              size_t ad_len, const uint8_t *expected_tag) {
  rocca_context ctx;
  uint8_t tag[ROCCA_TAG_SIZE], diff = 0;
  rocca_init(&ctx, key, iv);
  rocca_add_ad(&ctx, ad, ad_len);
  rocca_decrypt(&ctx, plain, cipher, msg_len);
  rocca_tag(&ctx, tag);
  for (int i = 0; i < ROCCA_TAG_SIZE; i++) diff |= (uint8_t)(tag[i] ^ expected_tag[i]);
  if (diff) {
    memset(plain, 0, msg_len);
    return -1;
  }
  return 0;
}

int bench_roccas_encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *plain,
                         uint8_t *cipher, size_t msg_len) {
  rocca_context ctx;
  rocca_init(&ctx, key, iv);
  rocca_encrypt(&ctx, cipher, plain, msg_len);
  return 0;
}

int bench_roccas_decrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *cipher,
                         uint8_t *plain, size_t msg_len) {
  rocca_context ctx;
  rocca_init(&ctx, key, iv);
  rocca_decrypt(&ctx, plain, cipher, msg_len);
  return 0;
}

int bench_roccas_verification(const uint8_t *key, const uint8_t *iv, const uint8_t *ad,
                              size_t ad_len, uint8_t *tag) {
  rocca_context ctx;
  rocca_init(&ctx, key, iv);
  rocca_add_ad(&ctx, ad, ad_len);
  rocca_tag(&ctx, tag);
  return 0;
}

const char *bench_roccas_code_path(void) {
#if defined(__AES__)
  return "reference code, AES-NI";
#elif defined(__ARM_NEON) && (defined(__ARM_FEATURE_AES) || defined(__ARM_FEATURE_CRYPTO))
  return "reference code, NEON adapter";
#else
  return "reference code, table-based software AES (not comparable)";
#endif
}

/* ---------------- AES-256-GCM / AES-256-CTR (OpenSSL) ---------------- */

#if defined(BENCH_HAVE_OPENSSL)
/*
 * The key schedule (AES round keys, GHASH key) is computed only when the key changes, the usual way
 * to use AES-GCM with a fixed key; each call then sets the IV and runs one message.  HiAE, AEGIS and
 * Rocca-S have no key schedule and initialize from the key in every call.
 */
typedef struct {
  EVP_CIPHER_CTX *ctx;
  uint8_t key[32];
  int keyed;
} keyed_ctx;
static keyed_ctx gcm_enc, gcm_dec, ctr_enc;

static int set_key_iv(keyed_ctx *k, const EVP_CIPHER *c, int enc, const uint8_t *key, const uint8_t *iv) {
  if (k->keyed && memcmp(k->key, key, 32) == 0)
    return EVP_CipherInit_ex(k->ctx, NULL, NULL, NULL, iv, enc) == 1;
  k->keyed = 0;
  if (EVP_CipherInit_ex(k->ctx, c, NULL, key, iv, enc) != 1) return 0;
  memcpy(k->key, key, 32);
  k->keyed = 1;
  return 1;
}

int bench_aesgcm_AEAD_encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *plain,
                              uint8_t *cipher, size_t msg_len, const uint8_t *ad, size_t ad_len,
                              uint8_t *tag) {
  EVP_CIPHER_CTX *c = gcm_enc.ctx;
  int n = 0, out = 0;
  if (!set_key_iv(&gcm_enc, EVP_aes_256_gcm(), 1, key, iv)) return -2;
  if (ad_len && EVP_EncryptUpdate(c, NULL, &n, ad, (int)ad_len) != 1) return -2;
  if (msg_len && EVP_EncryptUpdate(c, cipher, &out, plain, (int)msg_len) != 1) return -2;
  if (EVP_EncryptFinal_ex(c, cipher + out, &n) != 1) return -2;
  return EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1 ? 0 : -2;
}

int bench_aesgcm_AEAD_decrypt(const uint8_t *key, const uint8_t *iv, uint8_t *plain,
                              const uint8_t *cipher, size_t msg_len, const uint8_t *ad,
                              size_t ad_len, const uint8_t *expected_tag) {
  EVP_CIPHER_CTX *c = gcm_dec.ctx;
  int n = 0, out = 0;
  if (!set_key_iv(&gcm_dec, EVP_aes_256_gcm(), 0, key, iv)) return -2;
  if (ad_len && EVP_DecryptUpdate(c, NULL, &n, ad, (int)ad_len) != 1) return -2;
  if (msg_len && EVP_DecryptUpdate(c, plain, &out, cipher, (int)msg_len) != 1) return -2;
  if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)expected_tag) != 1) return -2;
  if (EVP_DecryptFinal_ex(c, plain + out, &n) != 1) {
    memset(plain, 0, msg_len);
    return -1;
  }
  return 0;
}

/* AES-256-CTR with the first 16 bytes of iv as the initial counter block */
int bench_aesgcm_encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *plain,
                         uint8_t *cipher, size_t msg_len) {
  int n = 0, out = 0;
  if (!set_key_iv(&ctr_enc, EVP_aes_256_ctr(), 1, key, iv)) return -2;
  if (msg_len && EVP_EncryptUpdate(ctr_enc.ctx, cipher, &out, plain, (int)msg_len) != 1) return -2;
  return EVP_EncryptFinal_ex(ctr_enc.ctx, cipher + out, &n) == 1 ? 0 : -2;
}

int bench_aesgcm_verification(const uint8_t *key, const uint8_t *iv, const uint8_t *ad,
                              size_t ad_len, uint8_t *tag) {
  return bench_aesgcm_AEAD_encrypt(key, iv, empty_buf, empty_buf, 0, ad, ad_len, tag);
}

const char *bench_aesgcm_code_path(void) {
  static char s[96];
  if (!s[0]) {
    const char *v = OpenSSL_version(OPENSSL_VERSION);
    size_t n = strlen(v);
    if (n > sizeof(s) - 12) n = sizeof(s) - 12;
    memcpy(s, v, n);
    memcpy(s + n, ", EVP", 6);
  }
  return s;
}
#endif

int bench_others_init(void) {
#if defined(BENCH_HAVE_SNOWV)
  if (bench_snowv_init() != 0) return -1;
#endif
  if (aegis_init() != 0) return -1;
#if defined(BENCH_HAVE_OPENSSL)
  gcm_enc.ctx = EVP_CIPHER_CTX_new();
  gcm_dec.ctx = EVP_CIPHER_CTX_new();
  ctr_enc.ctx = EVP_CIPHER_CTX_new();
  if (!gcm_enc.ctx || !gcm_dec.ctx || !ctr_enc.ctx) return -1;
#endif
  return 0;
}
