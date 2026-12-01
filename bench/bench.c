/* HiAE paper benchmark.
 *
 * Algorithms: HiAE (2026-11-30 ROTL40, the library with its per-microarchitecture assembly kernels
 * in src/asm), AEGIS-128L and AEGIS-256 (libaegis), Rocca (ToSC 2021) and Rocca-S (designers'
 * reference code), AES-256-GCM / AES-256-CTR (OpenSSL) and, with SNOWV=1, SNOW-V-GCM / SNOW-V.
 * Modes: encryption only, decryption only, AEAD seal and AEAD open (plus AD only with --extended).
 * Lengths: 64 B to 64 KiB (LENGTHS_FULL). Every algorithm passes known-answer vectors and 1,501
 * round trips before it is timed; rounds interleave the algorithms. Use matching authenticated
 * seal/open workloads for paper comparisons.
 */
#if !defined(_WIN32) && !defined(__APPLE__)
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#elif defined(__APPLE__)
#include <mach/mach_time.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#else
#include <time.h>
#endif
#if defined(__GNUC__) && (defined(__x86_64__) || defined(__i386__))
#include <cpuid.h>
#define BENCH_HAVE_CPUID 1
#endif

#include "kat_vectors.h"
#include "HiAE.h" /* ../include, library sources in ../src */
#include "baselines/others.h"

#ifndef HIAE_BENCH_CFLAGS
#define HIAE_BENCH_CFLAGS "unknown"
#endif
#ifndef HIAE_BENCH_FLAVOR
#define HIAE_BENCH_FLAVOR "custom"
#endif
#if defined(__clang__)
#define BENCH_COMPILER "clang " __clang_version__
#elif defined(__GNUC__)
#define BENCH_COMPILER "gcc " __VERSION__
#else
#define BENCH_COMPILER "unknown compiler"
#endif

/* ------------------------------------------------------------------------------------------------ */
/* HiAE through the public library API (runtime-dispatched backend, see --impl)                     */

static int bench_hiae_AEAD_encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *msg, uint8_t *ct,
                                   size_t len, const uint8_t *ad, size_t ad_len, uint8_t *tag) {
  return HiAE_encrypt(key, iv, msg, ct, len, ad, ad_len, tag);
}
static int bench_hiae_AEAD_decrypt(const uint8_t *key, const uint8_t *iv, uint8_t *msg, const uint8_t *ct,
                                   size_t len, const uint8_t *ad, size_t ad_len, const uint8_t *tag) {
  return HiAE_decrypt(key, iv, msg, ct, len, ad, ad_len, tag);
}
/* Encryption only: initialization + encryption, no AD, no tag. */
static int bench_hiae_encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *msg, uint8_t *ct, size_t len) {
  HiAE_state_t st;
  HiAE_init(&st, key, iv);
  HiAE_enc(&st, ct, msg, len);
  return 0;
}
/* Decryption only: initialization + decryption, no AD, no tag check. */
static int bench_hiae_decrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *ct, uint8_t *msg, size_t len) {
  HiAE_state_t st;
  HiAE_init(&st, key, iv);
  HiAE_dec(&st, msg, ct, len);
  return 0;
}
static int bench_hiae_verification(const uint8_t *key, const uint8_t *iv, const uint8_t *ad, size_t ad_len,
                                   uint8_t *tag) {
  return HiAE_mac(key, iv, ad, ad_len, tag);
}
/* Internal library hooks (src/hiae/HiAE_kernels.h): the assembly kernel set of the backend. */
int hiae_force_kernel(const char *name);
const char *hiae_kernel_name(void);
static const char *bench_hiae_code_path(void) {
  static char path[96];
  snprintf(path, sizeof(path), "%s/%s", HiAE_get_implementation_name(), hiae_kernel_name());
  return path;
}

/* ------------------------------------------------------------------------------------------------ */
/* variants                                                                                         */

typedef struct {
  const char *name; /* Cipher column of the CSV */
  int (*aead_encrypt)(const uint8_t *, const uint8_t *, const uint8_t *, uint8_t *, size_t,
                      const uint8_t *, size_t, uint8_t *);
  int (*aead_decrypt)(const uint8_t *, const uint8_t *, uint8_t *, const uint8_t *, size_t,
                      const uint8_t *, size_t, const uint8_t *);
  int (*encrypt)(const uint8_t *, const uint8_t *, const uint8_t *, uint8_t *, size_t);
  int (*decrypt)(const uint8_t *, const uint8_t *, const uint8_t *, uint8_t *, size_t); /* in, out */
  int (*mac)(const uint8_t *, const uint8_t *, const uint8_t *, size_t, uint8_t *);
  const char *(*code_path)(void);
  const kat_vector *kat;
  int kat_count;
  const char *kat_file;
  uint64_t roundtrip_hash; /* FNV-1a of all roundtrip ciphertexts and tags, see roundtrip() */
  size_t iv_len, tag_len;  /* nonce and tag bytes (the key is read from a 32-byte buffer) */
  int enc_is_aead;         /* encrypt() gives the AEAD ciphertext (else it is an XOR stream cipher) */
  int ok;
} variant;

/* dec: the unauthenticated decryption; a stream cipher decrypts with its encryption function */
#define OTHER(name, p, dec, kat, count, file, hash, iv_len, tag_len, enc_is_aead)                  \
  {name, p##AEAD_encrypt, p##AEAD_decrypt, p##encrypt, dec, p##verification, p##code_path, kat,    \
   count, file, hash, iv_len, tag_len, enc_is_aead, 0}

#ifdef BENCH_HAVE_SNOWV
#define BENCH_PROTOCOL "HiAE-rotl40-kernels-snowv"
#else
#define BENCH_PROTOCOL "HiAE-rotl40-kernels-four-modes"
#endif

static variant VARIANTS[] = {
    OTHER("HiAE", bench_hiae_, bench_hiae_decrypt, KAT_HIAE_ROTL40, KAT_HIAE_ROTL40_COUNT, "../test/vectors/hiae_rotl40_test_vectors.txt",
          0x44ebdc8c6302d8d3ull, 16, 16, 1),
#ifdef BENCH_HAVE_SNOWV
    OTHER("SNOW-V-GCM", bench_snowv_, bench_snowv_encrypt, KAT_SNOWV_GCM, KAT_SNOWV_GCM_COUNT,
          "vectors/snowv_gcm_test_vectors.txt", 0x40561d6317fb685bull, 16, 16, 0),
#endif
    OTHER("AEGIS-128L", bench_aegis128l_, bench_aegis128l_encrypt, KAT_AEGIS128L, KAT_AEGIS128L_COUNT,
          "vectors/aegis128l_test_vectors.txt", 0xde0f05fbef0dae9eull, 16, 16, 0),
    OTHER("AEGIS-256", bench_aegis256_, bench_aegis256_encrypt, KAT_AEGIS256, KAT_AEGIS256_COUNT,
          "vectors/aegis256_test_vectors.txt", 0x483547bbbb15daf5ull, 32, 16, 0),
    OTHER("Rocca", bench_rocca_, bench_rocca_decrypt, KAT_ROCCA, KAT_ROCCA_COUNT, "vectors/rocca_test_vectors.txt",
          0x07ebb7e30793e6a8ull, 16, 16, 1),
    OTHER("Rocca-S", bench_roccas_, bench_roccas_decrypt, KAT_ROCCAS, KAT_ROCCAS_COUNT, "vectors/roccas_test_vectors.txt",
          0x40a70328cd949d03ull, 16, 32, 1),
#if defined(BENCH_HAVE_OPENSSL)
    OTHER("AES-256-GCM", bench_aesgcm_, bench_aesgcm_encrypt, KAT_AES256GCM, KAT_AES256GCM_COUNT,
          "vectors/aes256gcm_test_vectors.txt", 0x395695370dec6005ull, 12, 16, 0),
#endif
};
#define NVAR ((int)(sizeof(VARIANTS) / sizeof(VARIANTS[0])))

/* ------------------------------------------------------------------------------------------------ */
/* platform: clock, core frequency, CPU name                                                        */

static double now_s(void) {
#if defined(_WIN32)
  static LARGE_INTEGER f;
  LARGE_INTEGER c;
  if (!f.QuadPart) QueryPerformanceFrequency(&f);
  QueryPerformanceCounter(&c);
  return (double)c.QuadPart / (double)f.QuadPart;
#elif defined(__APPLE__)
  static mach_timebase_info_data_t tb;
  if (!tb.denom) mach_timebase_info(&tb);
  return (double)mach_absolute_time() * tb.numer / tb.denom * 1e-9;
#else
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (double)t.tv_sec + (double)t.tv_nsec * 1e-9;
#endif
}

/* Core clock in GHz from 4 dependent register-register adds per loop iteration (0 if not available
 * here). Register operands: Golden Cove and later Intel cores fold chains of immediate adds at
 * rename. Newlines between the instructions: ';' starts a comment in Apple's assembler, which
 * once left a single add in the loop and reported four times the clock. */
static double core_ghz(void) {
#if defined(__GNUC__) && (defined(__x86_64__) || defined(__aarch64__))
  double best = 0;
  for (int r = 0; r < 3; r++) {
    uint64_t x = 0, one = 1, n = 25000000;
    __asm__ volatile("" : "+r"(one));
    double t0 = now_s();
    for (uint64_t i = 0; i < n; i++) {
#if defined(__x86_64__)
      __asm__ volatile("add %1, %0\n\tadd %1, %0\n\tadd %1, %0\n\tadd %1, %0" : "+r"(x) : "r"(one));
#else
      __asm__ volatile("add %0, %0, %1\n\tadd %0, %0, %1\n\tadd %0, %0, %1\n\tadd %0, %0, %1" : "+r"(x) : "r"(one));
#endif
    }
    double g = 4.0 * (double)n / (now_s() - t0) * 1e-9;
    if (g > best) best = g;
  }
  return best;
#else
  return 0;
#endif
}

static void trim(char *s) {
  size_t n = strlen(s), a = 0;
  while (n && (s[n - 1] == ' ' || s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == '\t')) s[--n] = 0;
  while (s[a] == ' ' || s[a] == '\t') a++;
  memmove(s, s + a, n - a + 1);
}

#if defined(__linux__)
static const char *arm_part_name(unsigned impl, unsigned part) {
  static const struct { unsigned impl, part; const char *name; } T[] = {
      {0x41, 0xd08, "ARM Cortex-A72"},   {0x41, 0xd0b, "ARM Cortex-A76"},
      {0x41, 0xd0c, "ARM Neoverse-N1"},  {0x41, 0xd40, "ARM Neoverse-V1"},
      {0x41, 0xd41, "ARM Cortex-A78"},   {0x41, 0xd44, "ARM Cortex-X1"},
      {0x41, 0xd47, "ARM Cortex-A710"},  {0x41, 0xd48, "ARM Cortex-X2"},
      {0x41, 0xd49, "ARM Neoverse-N2"},  {0x41, 0xd4e, "ARM Cortex-X3"},
      {0x41, 0xd4f, "ARM Neoverse-V2"},  {0x41, 0xd81, "ARM Cortex-A720"},
      {0x41, 0xd82, "ARM Cortex-X4"},    {0x41, 0xd84, "ARM Neoverse-V3"},
      {0x41, 0xd8e, "ARM Neoverse-N3"},  {0x48, 0xd01, "HiSilicon Kunpeng 920 (TaiShan v110)"},
      {0x48, 0xd02, "HiSilicon TaiShan v120"}, {0x61, 0x000, "Apple"},
      {0xc0, 0xac3, "AmpereOne"},        {0x51, 0x001, "Qualcomm Oryon"},
  };
  for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++)
    if (T[i].impl == impl && (T[i].part == part || impl == 0x61)) return T[i].name;
  return NULL;
}
#endif

static void cpu_name(char *out, size_t cap) {
  out[0] = 0;
#if defined(BENCH_HAVE_CPUID)
  unsigned int r[12];
  if (__get_cpuid_max(0x80000000u, NULL) >= 0x80000004u) {
    for (unsigned int i = 0; i < 3; i++)
      __get_cpuid(0x80000002u + i, &r[4 * i], &r[4 * i + 1], &r[4 * i + 2], &r[4 * i + 3]);
    char b[49];
    memcpy(b, r, 48);
    b[48] = 0;
    trim(b);
    snprintf(out, cap, "%s", b);
    if (out[0]) return;
  }
#endif
#if defined(__APPLE__)
  size_t len = cap;
  if (sysctlbyname("machdep.cpu.brand_string", out, &len, NULL, 0) == 0 && out[0]) return;
  len = cap;
  if (sysctlbyname("hw.model", out, &len, NULL, 0) == 0 && out[0]) return;
#endif
#if defined(__linux__)
  FILE *f = fopen("/proc/cpuinfo", "r");
  if (f) {
    char line[512], model[256] = "", hw[256] = "";
    unsigned impl = 0, part = 0;
    while (fgets(line, sizeof(line), f)) {
      char *c = strchr(line, ':');
      if (!c) continue;
      *c = 0;
      char *v = c + 1;
      trim(line);
      trim(v);
      if (!strcmp(line, "model name") && !model[0]) snprintf(model, sizeof(model), "%s", v);
      else if (!strcmp(line, "Hardware") && !hw[0]) snprintf(hw, sizeof(hw), "%s", v);
      else if (!strcmp(line, "CPU implementer") && !impl) impl = (unsigned)strtoul(v, NULL, 0);
      else if (!strcmp(line, "CPU part") && !part) part = (unsigned)strtoul(v, NULL, 0);
    }
    fclose(f);
    const char *arm = arm_part_name(impl, part);
    if (model[0]) snprintf(out, cap, "%s", model);
    else if (arm) snprintf(out, cap, "%s", arm);
    else if (hw[0]) snprintf(out, cap, "%s", hw);
    else if (impl) snprintf(out, cap, "ARM implementer 0x%02x part 0x%03x", impl, part);
    if (out[0]) return;
  }
#endif
  snprintf(out, cap, "unknown CPU");
}

/* ------------------------------------------------------------------------------------------------ */
/* self tests                                                                                       */

static int kat(const variant *v) {
  enum { CAP = 8192 };
  static uint8_t msg[CAP], ad[CAP], ct[CAP], out[CAP], out2[CAP], pt[CAP];
  uint8_t tag[32], otag[32];
  size_t tl = v->tag_len;
  int failed = 0;
  for (int k = 0; k < v->kat_count; k++) {
    const kat_vector *t = &v->kat[k];
    size_t ml = t->msg_len, al = t->ad_len;
    if (ml > CAP || al > CAP) return 0;
    if (ml) memcpy(msg, t->msg, ml), memcpy(ct, t->ct, ml);
    if (al) memcpy(ad, t->ad, al);
    memcpy(tag, t->tag, tl);
    int ok = 1;
    if (v->aead_encrypt(t->key, t->iv, msg, out, ml, ad, al, otag) != 0) ok = 0;
    if (memcmp(out, ct, ml) != 0 || memcmp(otag, tag, tl) != 0) ok = 0;
    if (v->aead_decrypt(t->key, t->iv, pt, ct, ml, ad, al, tag) != 0 || memcmp(pt, msg, ml) != 0) ok = 0;
    otag[0] = (uint8_t)(tag[0] ^ 1);
    memcpy(otag + 1, tag + 1, tl - 1);
    if (v->aead_decrypt(t->key, t->iv, pt, ct, ml, ad, al, otag) != -1) ok = 0;
    /* the two other timed functions: encrypt = AEAD ciphertext when there is no AD (HiAE, Rocca-S),
     * or an XOR stream cipher (AEGIS stream_xor, AES-CTR: applying it twice gives the message back);
     * verification = AEAD tag when there is no message */
    if (v->enc_is_aead) {
      if (al == 0) {
        v->encrypt(t->key, t->iv, msg, out, ml);
        if (memcmp(out, ct, ml) != 0) ok = 0;
        v->decrypt(t->key, t->iv, ct, out2, ml);
        if (memcmp(out2, msg, ml) != 0) ok = 0;
      }
    } else {
      /* CTR consumes a full 16-byte counter even for 12-byte GCM test IVs. */
      uint8_t stream_iv[32] = {0};
      memcpy(stream_iv, t->iv, v->iv_len);
      if (v->encrypt(t->key, stream_iv, msg, out, ml) != 0 || v->decrypt(t->key, stream_iv, out, out2, ml) != 0 ||
          memcmp(out2, msg, ml) != 0 || (ml >= 16 && memcmp(out, msg, ml) == 0))
        ok = 0;
    }
    if (ml == 0) {
      v->mac(t->key, t->iv, ad, al, otag);
      if (memcmp(otag, tag, tl) != 0) ok = 0;
    }
    if (!ok) fprintf(stderr, "  %s: known-answer vector #%d (%s) failed\n", v->name, k + 1, v->kat_file);
    failed += !ok;
  }
  return failed == 0;
}

static uint64_t rt_rng, rt_hash;
static uint8_t rb(void) {
  rt_rng ^= rt_rng << 13;
  rt_rng ^= rt_rng >> 7;
  rt_rng ^= rt_rng << 17;
  return (uint8_t)rt_rng;
}
static void mix(const uint8_t *p, size_t n) {
  for (size_t i = 0; i < n; i++) {
    rt_hash ^= p[i];
    rt_hash *= 1099511628211ull;
  }
}

/* All lengths 0..1200 and 300 random lengths below 20000, random AD of 0..63 bytes, every third
 * message decrypted in place and another third encrypted in place.  Same sequence and hash as tests/test_hiae_roundtrip.c of the analysis
 * repository.  Returns 1 if every message decrypts and the hash is the expected one. */
static int roundtrip(const variant *v, uint64_t *hash) {
  enum { MAXL = 20000 };
  static uint8_t pt[MAXL], ct[MAXL], out[MAXL], ad[64];
  uint8_t key[32], iv[32], tag[32];
  int fails = 0;
  rt_rng = 0x9E3779B97F4A7C15ull;
  rt_hash = 1469598103934665603ull;
  for (int k = 0; k < 1501; k++) {
    size_t len = (size_t)k;
    if (k > 1200) {
      uint32_t a = rb(), b = rb(), c = rb(); /* explicit order: the one gcc used in the original */
      len = (size_t)((a | b << 8 | c << 16) % MAXL);
    }
    size_t adl = rb() % 64;
    for (int i = 0; i < 32; i++) key[i] = rb();
    for (size_t i = 0; i < v->iv_len; i++) iv[i] = rb();
    for (size_t i = 0; i < adl; i++) ad[i] = rb();
    for (size_t i = 0; i < len; i++) pt[i] = rb();
    if (k % 3 == 1) {
      memcpy(ct, pt, len);
      if (v->aead_encrypt(key, iv, ct, ct, len, ad, adl, tag) != 0) return 0;
    } else {
      if (v->aead_encrypt(key, iv, pt, ct, len, ad, adl, tag) != 0) return 0;
    }
    mix(ct, len);
    mix(tag, v->tag_len);
    int r;
    if (k % 3 == 0) {
      memcpy(out, ct, len);
      r = v->aead_decrypt(key, iv, out, out, len, ad, adl, tag);
    } else {
      r = v->aead_decrypt(key, iv, out, ct, len, ad, adl, tag);
    }
    if (r != 0 || memcmp(out, pt, len) != 0) fails++;
  }
  *hash = rt_hash;
  return fails == 0 && rt_hash == v->roundtrip_hash;
}

/* SNOW-V vector 1 (first two blocks), and NIST SP 800-38A F.5.5 (first two blocks). */
static int stream_vectors_ok(void) {
  uint8_t out[32];
  int ok = 1;
  (void)out;
#ifdef BENCH_HAVE_SNOWV
  static const uint8_t zero[32] = {0};
  static const uint8_t snow[] = {
      0x69, 0xca, 0x6d, 0xaf, 0x9a, 0xe3, 0xb7, 0x2d,
      0xb1, 0x34, 0xa8, 0x5a, 0x83, 0x7e, 0x41, 0x9d,
      0xec, 0x08, 0xaa, 0xd3, 0x9d, 0x7b, 0x0f, 0x00,
      0x9b, 0x60, 0xb2, 0x8c, 0x53, 0x43, 0x00, 0xed};
  int snow_ok = bench_snowv_encrypt(zero, zero, zero, out, sizeof(out)) == 0 &&
                memcmp(out, snow, sizeof(out)) == 0;
  printf("Encryption-only vector: SNOW-V %s\n", snow_ok ? "PASS" : "FAIL");
  ok = snow_ok;
#endif
#if defined(BENCH_HAVE_OPENSSL)
  static const uint8_t key[] = {
      0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
      0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
      0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
      0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4};
  static const uint8_t ctr[] = {
      0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
      0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff};
  static const uint8_t plain[] = {
      0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
      0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
      0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
      0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51};
  static const uint8_t cipher[] = {
      0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5,
      0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3, 0xd2, 0x28,
      0xf4, 0x43, 0xe3, 0xca, 0x4d, 0x62, 0xb5, 0x9a,
      0xca, 0x84, 0xe9, 0x90, 0xca, 0xca, 0xf5, 0xc5};
  int ctr_ok = bench_aesgcm_encrypt(key, ctr, plain, out, sizeof(out)) == 0 &&
               memcmp(out, cipher, sizeof(out)) == 0;
  printf("Encryption-only vector: AES-256-CTR %s\n", ctr_ok ? "PASS" : "FAIL");
  ok = ok && ctr_ok;
#endif
  return ok;
}

static int self_test(void) {
  int all = stream_vectors_ok();
  printf("Self test (known-answer vectors, 1501-message roundtrip):\n");
  for (int i = 0; i < NVAR; i++) {
    variant *v = &VARIANTS[i];
    uint64_t h = 0;
    int k = kat(v), r = roundtrip(v, &h);
    v->ok = k && r;
    all &= v->ok;
    printf("  %-11s KAT %-4s roundtrip %-4s hash %016llx (expected %016llx)  %s\n", v->name,
           k ? "ok" : "FAIL", r ? "ok" : "FAIL", (unsigned long long)h,
           (unsigned long long)v->roundtrip_hash, v->ok ? "PASS" : "FAIL: not timed");
  }
  return all;
}

/* ------------------------------------------------------------------------------------------------ */
/* timing                                                                                           */

enum { MODE_ENC, MODE_DEC, MODE_AEAD, MODE_AEAD_DEC, MODE_AD, NMODES };
#define STREAM_MODE(m) ((m) == MODE_ENC || (m) == MODE_DEC) /* no AD, no tag */
static const char *cipher_name(const variant *v, int mode) {
  if (STREAM_MODE(mode)) {
    if (!strcmp(v->name, "AES-256-GCM")) return "AES-256-CTR";
    if (!strcmp(v->name, "SNOW-V-GCM")) return "SNOW-V";
  }
  return v->name;
}

static const char *MODE_NAMES[NMODES] = {"Encryption Only", "Decryption Only", "AEAD", "AEAD Decrypt", "AD Only"};
static const char *MODE_NOTES[NMODES] = {
    "HiAE: HiAE_init + HiAE_enc, initialization + encryption, no AD, no tag; Rocca and Rocca-S the same; "
    "AEGIS stream_xor; AES-256-CTR",
    "HiAE: HiAE_init + HiAE_dec, initialization + decryption, no AD, no tag check; Rocca and Rocca-S "
    "the same; AEGIS stream_xor, AES-256-CTR and SNOW-V decrypt with their encryption",
    "AEAD encryption with 48 bytes of AD",
    "AEAD decryption with 48 bytes of AD, valid tag",
    "AEAD over Length bytes of AD and an empty message"};

#define AD_LEN 48
#define MAX_LEN 65536
static const size_t LENGTHS_FULL[] = {64, 256, 1024, 4096, 8192, 16384, 65536};
static const size_t LENGTHS_QUICK[] = {64, 1024, 16384, 65536};
#define MAX_LENGTHS (sizeof(LENGTHS_FULL) / sizeof(LENGTHS_FULL[0]))

static uint8_t KEY[32], IV[32], AD[AD_LEN], *buf_pt, *buf_ct, *buf_out, *buf_dct, *buf_sct, *buf_ad;
static uint8_t buf_dtag[32];
static volatile uint8_t sink;

/* Seconds for iters calls; buf_dct / buf_dtag must hold this variant's AEAD encryption of buf_pt for
 * MODE_AEAD_DEC, buf_sct its unauthenticated encryption for MODE_DEC (see prepare()). */
static double run(const variant *v, int mode, size_t len, uint64_t iters) {
  uint8_t tag[32] = {0};
  int r = 0;
  double t0 = now_s();
  switch (mode) {
  case MODE_ENC:
    for (uint64_t i = 0; i < iters; i++) r |= v->encrypt(KEY, IV, buf_pt, buf_ct, len);
    break;
  case MODE_DEC:
    for (uint64_t i = 0; i < iters; i++) r |= v->decrypt(KEY, IV, buf_sct, buf_out, len);
    break;
  case MODE_AEAD:
    for (uint64_t i = 0; i < iters; i++) r |= v->aead_encrypt(KEY, IV, buf_pt, buf_ct, len, AD, AD_LEN, tag);
    break;
  case MODE_AEAD_DEC:
    for (uint64_t i = 0; i < iters; i++) r |= v->aead_decrypt(KEY, IV, buf_out, buf_dct, len, AD, AD_LEN, buf_dtag);
    break;
  default:
    for (uint64_t i = 0; i < iters; i++) r |= v->mac(KEY, IV, buf_ad, len, tag);
    break;
  }
  double t = now_s() - t0;
  if (r != 0) {
    fprintf(stderr, "%s %s %zu: call failed (%d)\n", v->name, MODE_NAMES[mode], len, r);
    exit(1);
  }
  sink ^= (uint8_t)(tag[0] ^ buf_ct[0] ^ buf_out[0]);
  return t;
}

static void prepare(const variant *v, int mode, size_t len) {
  if (mode == MODE_DEC) {
    if (v->encrypt(KEY, IV, buf_pt, buf_sct, len) != 0 || v->decrypt(KEY, IV, buf_sct, buf_out, len) != 0 ||
        memcmp(buf_out, buf_pt, len) != 0) {
      fprintf(stderr, "%s: unauthenticated decryption does not invert encryption\n", v->name);
      exit(1);
    }
    return;
  }
  if (mode == MODE_AEAD_DEC &&
      v->aead_encrypt(KEY, IV, buf_pt, buf_dct, len, AD, AD_LEN, buf_dtag) != 0) {
    fprintf(stderr, "%s: could not prepare authenticated input\n", v->name);
    exit(1);
  }
}

static uint64_t calibrate(const variant *v, int mode, size_t len, double target) {
  uint64_t iters = 1;
  double t;
  prepare(v, mode, len);
  run(v, mode, len, 1); /* warm-up */
  for (;;) {
    t = run(v, mode, len, iters);
    if (t >= 0.005) break;
    iters *= t < 0.0005 ? 16 : 2;
  }
  return (uint64_t)((double)iters * target / t) + 1;
}

static int cmp_double(const void *a, const void *b) {
  double x = *(const double *)a, y = *(const double *)b;
  return x < y ? -1 : x > y;
}

static void csv_field(FILE *f, const char *s) {
  if (strpbrk(s, ",\"\n")) {
    fputc('"', f);
    for (; *s; s++) {
      if (*s == '"') fputc('"', f);
      fputc(*s, f);
    }
    fputc('"', f);
  } else {
    fputs(s, f);
  }
}

static FILE *open_out(const char *dir, const char *tag, const char *suffix, char *path, size_t cap) {
  snprintf(path, cap, "%s/%s_%s.csv", dir, tag, suffix);
  FILE *f = fopen(path, "w");
  if (!f) perror(path);
  return f;
}

static void usage(const char *argv0) {
  printf("usage: %s [--test] [--quick] [--extended] [--rounds N] [--time-ms T] [--cpu NAME] [--out-dir DIR] [--tag TAG]\n"
         "       [--impl NAME] [--kernel NAME|intrin]\n"
         "  --test       self tests only\n"
         "  --extended   also measure AD-only (diagnostic)\n"
         "  --quick      4 lengths, 3 rounds of 20 ms (a fast check, not for reporting)\n"
         "  --rounds N   interleaved rounds per case (default 5)\n"
         "  --time-ms T  target time of one case in one round (default 50)\n"
         "  --cpu NAME   CPU name for the CSV (default: detected)\n"
         "  --out-dir D  directory for the CSV files (default results)\n"
         "  --tag TAG    file name prefix (default: CPU name and build flavor)\n"
         "  --impl NAME  force a HiAE backend: VAES+AVX512, AES-NI, AES-NI-SSE, SSSE3-VPERM,\n"
         "               ARM SHA3, ARM NEON, NEON-VPERM, Software (fallbacks need a portable build)\n"
         "               (default: the fastest one this CPU supports)\n"
         "  --only LIST  time only these algorithms (comma-separated names as in the CSV, e.g.\n"
         "               SNOW-V-GCM); all of them are still self-tested\n"
         "  --kernel K   force a HiAE assembly kernel set of that backend (e.g. vaes-znver5), or\n"
         "               \"intrin\" for its intrinsics (default: chosen for this CPU)\n",
         argv0);
}

int main(int argc, char **argv) {
  int test_only = 0, quick = 0, extended = 0, rounds = 5;
  double time_ms = 50;
  char cpu[256] = "", tag[300] = "";
  const char *out_dir = "results";
  const char *only = NULL;
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "--test")) test_only = 1;
    else if (!strcmp(argv[i], "--quick")) quick = 1;
    else if (!strcmp(argv[i], "--extended")) extended = 1;
    else if (!strcmp(argv[i], "--rounds") && i + 1 < argc) rounds = atoi(argv[++i]);
    else if (!strcmp(argv[i], "--time-ms") && i + 1 < argc) time_ms = atof(argv[++i]);
    else if (!strcmp(argv[i], "--cpu") && i + 1 < argc) snprintf(cpu, sizeof(cpu), "%s", argv[++i]);
    else if (!strcmp(argv[i], "--out-dir") && i + 1 < argc) out_dir = argv[++i];
    else if (!strcmp(argv[i], "--tag") && i + 1 < argc) snprintf(tag, sizeof(tag), "%s", argv[++i]);
    else if (!strcmp(argv[i], "--impl") && i + 1 < argc) {
      if (HiAE_force_implementation(argv[++i]) != 0) {
        fprintf(stderr, "HiAE implementation '%s' is unknown or not supported by this CPU\n", argv[i]);
        return 2;
      }
    }
    else if (!strcmp(argv[i], "--only") && i + 1 < argc) only = argv[++i];
    else if (!strcmp(argv[i], "--kernel") && i + 1 < argc) {
      if (hiae_force_kernel(argv[++i]) != 0) {
        fprintf(stderr, "HiAE kernel set '%s' is unknown, not runnable here or not of backend %s\n", argv[i],
                HiAE_get_implementation_name());
        return 2;
      }
    }
    else {
      usage(argv[0]);
      return !strcmp(argv[i], "--help") || !strcmp(argv[i], "-h") ? 0 : 2;
    }
  }
  if (quick) {
    if (rounds == 5) rounds = 3;
    if (time_ms == 50) time_ms = 20;
  }
  if (rounds < 1 || rounds > 64 || !(time_ms >= 1 && time_ms <= 10000)) {
    fprintf(stderr, "Use 1..64 rounds and 1..10000 ms per case\n");
    return 2;
  }
  if (!quick && !test_only && (rounds < 5 || time_ms < 50)) {
    fprintf(stderr, "Paper runs require at least 5 rounds and 50 ms per case; use --quick for smoke tests\n");
    return 2;
  }
#if !defined(BENCH_HAVE_OPENSSL)
  if (!quick && !test_only)
    fprintf(stderr, "WARNING: built without OpenSSL libcrypto: AES-256-GCM / AES-256-CTR are not measured\n");
#endif
  const int first_mode = MODE_ENC;
  const int end_mode = extended ? NMODES : MODE_AEAD_DEC + 1;
  if (!cpu[0]) cpu_name(cpu, sizeof(cpu));

  printf("HiAE paper benchmark 2026-12-01 (HiAE ROTL40, per-microarchitecture kernels)\n");
  printf("CPU:      %s\n", cpu);
  printf("Compiler: %s\n", BENCH_COMPILER);
  printf("Flags:    %s (build flavor %s)\n", HIAE_BENCH_CFLAGS, HIAE_BENCH_FLAVOR);
  if (bench_others_init() != 0) {
    fprintf(stderr, "initialization of libaegis or OpenSSL failed\n");
    return 2;
  }
#if !defined(BENCH_HAVE_OPENSSL)
  printf("AES-256-GCM: not built (OpenSSL was not found at build time)\n");
#endif
  printf("Code path:\n");
  for (int i = 0; i < NVAR; i++) printf("  %-11s %s\n", VARIANTS[i].name, VARIANTS[i].code_path());
  int all_ok = self_test();
  if (!all_ok || test_only) return all_ok ? 0 : 1;
  if (only) {
    /* time the listed algorithms only (a supplement to an earlier full run) */
    int any = 0;
    for (int i = 0; i < NVAR; i++) {
      const char *n = VARIANTS[i].name, *p = strstr(only, n);
      size_t l = strlen(n);
      int listed = 0;
      for (; p; p = strstr(p + 1, n))
        if ((p == only || p[-1] == ',') && (p[l] == 0 || p[l] == ',')) listed = 1;
      if (!listed) VARIANTS[i].ok = 0;
      any |= listed;
    }
    if (!any) {
      fprintf(stderr, "--only %s matches no algorithm\n", only);
      return 2;
    }
    printf("Timing only: %s\n", only);
  }

  double ghz = core_ghz();
  if (ghz > 0) printf("Core clock (estimate, dependent adds): %.2f GHz\n", ghz);
  else printf("Core clock: not measured on this platform (cycles/byte omitted)\n");

  const size_t *lengths = quick ? LENGTHS_QUICK : LENGTHS_FULL;
  int nlen = quick ? (int)(sizeof(LENGTHS_QUICK) / sizeof(size_t)) : (int)(sizeof(LENGTHS_FULL) / sizeof(size_t));
  buf_pt = malloc(MAX_LEN);
  buf_ct = malloc(MAX_LEN);
  buf_out = malloc(MAX_LEN);
  buf_dct = malloc(MAX_LEN);
  buf_sct = malloc(MAX_LEN);
  buf_ad = malloc(MAX_LEN);
  if (!buf_pt || !buf_ct || !buf_out || !buf_dct || !buf_sct || !buf_ad) return 2;
  memset(KEY, 1, sizeof(KEY));
  memset(IV, 1, sizeof(IV));
  memset(AD, 1, sizeof(AD));
  memset(buf_pt, 1, MAX_LEN);
  memset(buf_ad, 1, MAX_LEN);
  memset(buf_ct, 0, MAX_LEN);
  memset(buf_out, 0, MAX_LEN);

  /* results[variant][mode][length][round] in Gbps */
  enum { MAXR = 64 };
  if (rounds > MAXR) rounds = MAXR;
  static double gbps[NVAR][NMODES][MAX_LENGTHS][MAXR];
  static double secs[NVAR][NMODES][MAX_LENGTHS][MAXR];
  static uint64_t iters[NVAR][NMODES][MAX_LENGTHS];
  double target = time_ms * 1e-3;

  printf("Calibrating iteration counts (%.0f ms per case)...\n", time_ms);
  for (int m = first_mode; m < end_mode; m++)
    for (int l = 0; l < nlen; l++)
      for (int v = 0; v < NVAR; v++)
        if (VARIANTS[v].ok) iters[v][m][l] = calibrate(&VARIANTS[v], m, lengths[l], target);
  printf("Timing: %d interleaved rounds x %d modes x %d lengths x %d variants...\n", rounds, end_mode - first_mode, nlen, NVAR);
  for (int r = 0; r < rounds; r++) {
    for (int m = first_mode; m < end_mode; m++)
      for (int l = 0; l < nlen; l++)
        for (int k = 0; k < NVAR; k++) {
          int v = (k + r) % NVAR;
          if (!VARIANTS[v].ok) continue;
          prepare(&VARIANTS[v], m, lengths[l]);
          double t = run(&VARIANTS[v], m, lengths[l], iters[v][m][l]);
          secs[v][m][l][r] = t;
          gbps[v][m][l][r] = (double)iters[v][m][l] * (double)lengths[l] / (t * 1.25e8);
        }
    printf("  round %d/%d done\n", r + 1, rounds);
  }

  static double med[NVAR][NMODES][MAX_LENGTHS], best[NVAR][NMODES][MAX_LENGTHS];
  int noisy = 0, cases = 0;
  for (int v = 0; v < NVAR; v++)
    for (int m = first_mode; m < end_mode; m++)
      for (int l = 0; l < nlen; l++) {
        double s[MAXR];
        if (!VARIANTS[v].ok) continue;
        memcpy(s, gbps[v][m][l], sizeof(double) * (size_t)rounds);
        qsort(s, (size_t)rounds, sizeof(double), cmp_double);
        med[v][m][l] = rounds % 2 ? s[rounds / 2] : 0.5 * (s[rounds / 2 - 1] + s[rounds / 2]);
        best[v][m][l] = s[rounds - 1];
        cases++;
        if (s[0] > 0 && s[rounds - 1] > 1.10 * s[0]) noisy++;
      }

  printf("\nSpeed in Gbps (median of %d rounds).\n", rounds);
  for (int m = first_mode; m < end_mode; m++) {
    printf("\n%s  (%s)\n", MODE_NAMES[m], MODE_NOTES[m]);
    printf("%8s", "Length");
    for (int v = 0; v < NVAR; v++) printf(" %11s", cipher_name(&VARIANTS[v], m));
    printf("\n");
    for (int l = 0; l < nlen; l++) {
      printf("%8zu", lengths[l]);
      for (int v = 0; v < NVAR; v++) {
        if (VARIANTS[v].ok) printf(" %11.2f", med[v][m][l]);
        else printf(" %11s", "-");
      }
      printf("\n");
    }
    if (ghz > 0) {
      printf("%8s", "c/B");
      for (int v = 0; v < NVAR; v++) {
        double g = med[v][m][nlen - 1];
        if (g > 0) printf(" %11.3f", ghz * 1e9 / (g * 1.25e8)); else printf(" %11s", "-");
      }
      printf("   (cycles/byte at %zu B, estimated core clock)\n", lengths[nlen - 1]);
    }
  }

  if (rounds > 1 && noisy * 10 > cases)
    printf("\nWARNING: in %d of %d cases the fastest and slowest round differ by more than 10%%; the machine\n"
           "was probably busy (other programs, power management). Rerun on an idle machine, or with more\n"
           "rounds (--rounds 9).\n", noisy, cases);
  else if (rounds > 1)
    printf("\nRound-to-round spread: %d of %d cases above 10%%.\n", noisy, cases);

  if (!tag[0]) {
    size_t n = 0;
    for (const char *s = cpu; *s && n + 1 < sizeof(tag); s++) {
      char c = *s;
      int alnum = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
      if (alnum) tag[n++] = c;
      else if (n && tag[n - 1] != '_') tag[n++] = '_';
    }
    while (n && tag[n - 1] == '_') n--;
    tag[n] = 0;
    char fl[64];
    size_t k = 0;
    for (const char *s = HIAE_BENCH_FLAVOR; *s && k + 1 < sizeof(fl); s++)
      fl[k++] = ((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || *s == '-') ? *s : '_';
    fl[k] = 0;
    snprintf(tag + n, sizeof(tag) - n, "_rotl40_kernels_%s"
#ifdef BENCH_HAVE_SNOWV
             "_snowv"
#endif
             , fl);
  }
  char path[512];
  FILE *f = open_out(out_dir, tag, "speed", path, sizeof(path));
  if (!f) return 2;
  {
    fprintf(f, "Cipher,Mode,CPU,Length,Speed\n");
    for (int v = 0; v < NVAR; v++)
      for (int m = first_mode; m < end_mode; m++)
        for (int l = 0; l < nlen; l++) {
          if (!VARIANTS[v].ok) continue;
          fprintf(f, "%s,%s,", cipher_name(&VARIANTS[v], m), MODE_NAMES[m]);
          csv_field(f, cpu);
          fprintf(f, ",%zu,%.2f\n", lengths[l], med[v][m][l]);
        }
    if (ferror(f)) { fclose(f); return 2; }
    if (fclose(f) != 0) return 2;
    printf("\nwrote %s (Concyclics/HiAE Speed/speed.csv format, median Gbps)\n", path);
  }
  f = open_out(out_dir, tag, "detail", path, sizeof(path));
  if (!f) return 2;
  {
    fprintf(f, "Cipher,Mode,CPU,Length,Round,Iterations,Seconds,Gbps,CyclesPerByte,MedianGbps,BestGbps,"
               "CoreGHz,CodePath,Compiler,Flags,Profile,Protocol,ADBytes,NonceBytes,TagBytes,TargetMs\n");
    for (int v = 0; v < NVAR; v++)
      for (int m = first_mode; m < end_mode; m++)
        for (int l = 0; l < nlen; l++)
          for (int r = 0; r < rounds; r++) {
            if (!VARIANTS[v].ok) continue;
            double g = gbps[v][m][l][r];
            fprintf(f, "%s,%s,", cipher_name(&VARIANTS[v], m), MODE_NAMES[m]);
            csv_field(f, cpu);
            fprintf(f, ",%zu,%d,%llu,%.6f,%.4f,", lengths[l], r + 1, (unsigned long long)iters[v][m][l],
                    secs[v][m][l][r], g);
            if (ghz > 0) fprintf(f, "%.4f", ghz * 1e9 / (g * 1.25e8));
            fprintf(f, ",%.4f,%.4f,%.3f,", med[v][m][l], best[v][m][l], ghz);
            csv_field(f, VARIANTS[v].code_path());
            fputc(',', f);
            csv_field(f, BENCH_COMPILER);
            fputc(',', f);
            csv_field(f, HIAE_BENCH_CFLAGS);
            fprintf(f, ",%s," BENCH_PROTOCOL ",%zu,%zu,%zu,%.1f\n",
                    quick ? "smoke" : "paper", m == MODE_AD ? lengths[l] : STREAM_MODE(m) ? 0u : AD_LEN,
                    (STREAM_MODE(m) && !strcmp(VARIANTS[v].name, "AES-256-GCM")) ? (size_t)16 : VARIANTS[v].iv_len,
                    STREAM_MODE(m) ? (size_t)0 : VARIANTS[v].tag_len, time_ms);
          }
    if (ferror(f)) { fclose(f); return 2; }
    if (fclose(f) != 0) return 2;
    printf("wrote %s (every round, with code path, compiler and flags)\n", path);
  }
  (void)sink;
  return all_ok ? 0 : 1;
}
