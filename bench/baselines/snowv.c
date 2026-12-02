/* Single-record SNOW-V and SNOW-V-GCM adapters for Intel IPSec MB v1.5. */
#include "others.h"
#include <intel-ipsec-mb.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static IMB_MGR *mgr;
static char implementation[96];

static void cleanup(void) { free_mb_mgr(mgr); }

int bench_snowv_init(void) {
  IMB_ARCH arch;
  mgr = alloc_mb_mgr(0);
  if (!mgr) return -1;
  atexit(cleanup);
  init_mb_mgr_auto(mgr, &arch);
  if (arch == IMB_ARCH_NONE || imb_get_errno(mgr)) return -1;
  const char *isa = arch == IMB_ARCH_AVX512 ? "AVX512" :
                    arch == IMB_ARCH_AVX2 ? "AVX2" : arch == IMB_ARCH_AVX ? "AVX" : "SSE";
  snprintf(implementation, sizeof(implementation), "Intel IPSec MB %s, %s manager, single job",
           imb_get_version_str(), isa);
  return 0;
}

const char *bench_snowv_code_path(void) { return implementation; }

static int process(const uint8_t *key, const uint8_t *iv, const uint8_t *src, uint8_t *dst,
                   size_t len, const uint8_t *ad, size_t ad_len, uint8_t *tag,
                   IMB_CIPHER_DIRECTION direction) {
  IMB_JOB *job = IMB_GET_NEXT_JOB(mgr);
  job->cipher_direction = direction;
  job->chain_order = IMB_ORDER_HASH_CIPHER;
  job->cipher_mode = tag ? IMB_CIPHER_SNOW_V_AEAD : IMB_CIPHER_SNOW_V;
  job->hash_alg = tag ? IMB_AUTH_SNOW_V_AEAD : IMB_AUTH_NULL;
  job->enc_keys = key;
  job->key_len_in_bytes = 32;
  job->iv = iv;
  job->iv_len_in_bytes = 16;
  job->src = src;
  job->dst = dst;
  job->cipher_start_src_offset_in_bytes = 0;
  job->msg_len_to_cipher_in_bytes = len;
  job->auth_tag_output = tag;
  job->auth_tag_output_len_in_bytes = tag ? 16 : 0;
  job->u.SNOW_V_AEAD.aad = ad;
  job->u.SNOW_V_AEAD.aad_len_in_bytes = ad_len;
  job = IMB_SUBMIT_JOB(mgr);
  return job && job->status == IMB_STATUS_COMPLETED ? 0 : -2;
}

int bench_snowv_encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *src, uint8_t *dst,
                        size_t len) {
  return process(key, iv, src, dst, len, NULL, 0, NULL, IMB_DIR_ENCRYPT);
}

int bench_snowv_AEAD_encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *src, uint8_t *dst,
                             size_t len, const uint8_t *ad, size_t ad_len, uint8_t *tag) {
  return process(key, iv, src, dst, len, ad, ad_len, tag, IMB_DIR_ENCRYPT);
}

int bench_snowv_AEAD_decrypt(const uint8_t *key, const uint8_t *iv, uint8_t *dst, const uint8_t *src,
                             size_t len, const uint8_t *ad, size_t ad_len, const uint8_t *expected) {
  uint8_t tag[16];
  int rc = process(key, iv, src, dst, len, ad, ad_len, tag, IMB_DIR_DECRYPT);
  if (rc) return rc;
  if (CRYPTO_memcmp(tag, expected, sizeof(tag)) == 0) return 0;
  memset(dst, 0, len);
  return -1;
}

int bench_snowv_verification(const uint8_t *key, const uint8_t *iv, const uint8_t *ad,
                             size_t ad_len, uint8_t *tag) {
  uint8_t empty = 0;
  return bench_snowv_AEAD_encrypt(key, iv, &empty, &empty, 0, ad, ad_len, tag);
}
