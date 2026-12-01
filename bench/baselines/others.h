/*
 * Other AEADs in the benchmark (2026-11-02), behind the same function shapes as the HiAE builds
 * (bench/variants.h), so that bench/bench.c can time them the same way:
 *   AEGIS-128L and AEGIS-256  libaegis (others/libaegis), 128-bit tags;
 *   Rocca                     written from the ToSC 2021 paper's reference code (baselines/rocca), 128-bit tag;
 *   Rocca-S                   reference code of the designers (others/rocca-s), 256-bit tag;
 *   AES-256-GCM               OpenSSL EVP (only if built with -DBENCH_HAVE_OPENSSL), 96-bit IV.
 * "encrypt" is the unauthenticated mode of each: AEGIS stream_xor, Rocca-S init + encryption without
 * the tag, AES-256-CTR. The stream ciphers decrypt with the same function; Rocca and Rocca-S have
 * bench_rocca_decrypt / bench_roccas_decrypt (init + decryption without the tag).  "verification" is the AEAD over associated data only (empty message).
 */
#ifndef BENCH_OTHERS_H
#define BENCH_OTHERS_H
#include <stddef.h>
#include <stdint.h>

#define BENCH_DECLARE_OTHER(p)                                                                     \
  int p##AEAD_encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *plain, uint8_t *cipher, \
                      size_t msg_len, const uint8_t *ad, size_t ad_len, uint8_t *tag);             \
  int p##AEAD_decrypt(const uint8_t *key, const uint8_t *iv, uint8_t *plain, const uint8_t *cipher, \
                      size_t msg_len, const uint8_t *ad, size_t ad_len,                            \
                      const uint8_t *expected_tag);                                                \
  int p##encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *plain, uint8_t *cipher,      \
                 size_t msg_len);                                                                  \
  int p##verification(const uint8_t *key, const uint8_t *iv, const uint8_t *ad, size_t ad_len,     \
                      uint8_t *tag);                                                               \
  const char *p##code_path(void);

BENCH_DECLARE_OTHER(bench_aegis128l_)
BENCH_DECLARE_OTHER(bench_aegis256_)
BENCH_DECLARE_OTHER(bench_rocca_)
int bench_rocca_decrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *cipher, uint8_t *plain,
                        size_t msg_len);
BENCH_DECLARE_OTHER(bench_roccas_)
int bench_roccas_decrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *cipher, uint8_t *plain,
                         size_t msg_len);
#if defined(BENCH_HAVE_SNOWV)
BENCH_DECLARE_OTHER(bench_snowv_)
int bench_snowv_init(void);
#endif
#if defined(BENCH_HAVE_OPENSSL)
BENCH_DECLARE_OTHER(bench_aesgcm_)
#endif

/* aegis_init() and OpenSSL setup; returns 0 on success */
int bench_others_init(void);

#endif
