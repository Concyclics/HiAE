/* Helpers shared by the HiAE test programs. */
#ifndef HIAE_TEST_COMMON_H
#define HIAE_TEST_COMMON_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "HiAE.h"

/* Every backend name the library knows; unavailable ones are skipped. */
static const char *const TEST_BACKENDS[] = { "VAES+AVX512", "AES-NI",   "AES-NI-SSE", "SSSE3-VPERM",
                                             "ARM SHA3",    "ARM NEON", "NEON-VPERM", "Software" };
#define TEST_NUM_BACKENDS ((int) (sizeof TEST_BACKENDS / sizeof TEST_BACKENDS[0]))

/*
 * Internal library hooks for tests and benchmarks (src/hiae/HiAE_kernels.h):
 * assembly kernel sets per microarchitecture inside a backend.
 */
#ifndef HIAE_TEST_NO_KERNEL_HOOKS
int         hiae_kernel_names(const char **names, int max);
int         hiae_force_kernel(const char *name);
const char *hiae_kernel_name(void);
const char *hiae_uarch_name(void);
#else
/* For building the benchmark against an older library without the hooks. */
static int hiae_kernel_names(const char **names, int max) { (void) names; (void) max; return 0; }
static int hiae_force_kernel(const char *name) { return name == NULL || strcmp(name, "intrin") == 0 ? 0 : -1; }
static const char *hiae_kernel_name(void) { return "n/a"; }
static const char *hiae_uarch_name(void) { return "n/a"; }
#endif

/*
 * Test targets: every available backend with its intrinsic implementation
 * ("intrin") and with each assembly kernel set this CPU can run for it.
 * TEST_IMPLS[i] is the label "backend" or "backend/kernel".
 */
#define TEST_MAX_TARGETS 64
static const char *test_target_backend[TEST_MAX_TARGETS];
static const char *test_target_kernel[TEST_MAX_TARGETS];
static char        test_target_label[TEST_MAX_TARGETS][64];
static const char *TEST_IMPLS[TEST_MAX_TARGETS];
static int         test_num_targets = -1;

static inline int
test_targets(void)
{
    if (test_num_targets >= 0)
        return test_num_targets;
    const char *kernels[TEST_MAX_TARGETS];
    int         nk = hiae_kernel_names(kernels, TEST_MAX_TARGETS);
    int         n  = 0;
    if (nk > TEST_MAX_TARGETS)
        nk = TEST_MAX_TARGETS;
    for (int b = 0; b < TEST_NUM_BACKENDS && n < TEST_MAX_TARGETS; b++) {
        if (HiAE_force_implementation(TEST_BACKENDS[b]) != 0)
            continue;
        int with_kernels = 0;
        for (int k = 0; k < nk && n < TEST_MAX_TARGETS; k++) {
            if (hiae_force_kernel(kernels[k]) != 0)
                continue;
            test_target_backend[n] = TEST_BACKENDS[b];
            test_target_kernel[n]  = kernels[k];
            snprintf(test_target_label[n], sizeof test_target_label[n], "%s/%s", TEST_BACKENDS[b],
                     kernels[k]);
            n++;
            with_kernels = 1;
        }
        if (n < TEST_MAX_TARGETS) {
            test_target_backend[n] = TEST_BACKENDS[b];
            test_target_kernel[n]  = "intrin";
            snprintf(test_target_label[n], sizeof test_target_label[n], "%s%s", TEST_BACKENDS[b],
                     with_kernels ? "/intrin" : "");
            n++;
        }
        hiae_force_kernel(NULL);
    }
    HiAE_force_implementation(NULL);
    for (int i = 0; i < n; i++)
        TEST_IMPLS[i] = test_target_label[i];
    test_num_targets = n;
    return n;
}
#define TEST_NUM_IMPLS test_targets()

/* Selects target i; returns 0 on success. */
static inline int
test_select_impl(int i)
{
    if (i < 0 || i >= test_targets())
        return -1;
    if (HiAE_force_implementation(test_target_backend[i]) != 0)
        return -1;
    return hiae_force_kernel(test_target_kernel[i]);
}

/* xorshift64, deterministic across platforms */
static uint64_t test_rng_state = 0x9E3779B97F4A7C15ull;
static inline uint64_t
test_rand(void)
{
    test_rng_state ^= test_rng_state << 13;
    test_rng_state ^= test_rng_state >> 7;
    test_rng_state ^= test_rng_state << 17;
    return test_rng_state;
}
static inline void
test_fill(uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        p[i] = (uint8_t) test_rand();
    }
}

static inline int
test_all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) {
        acc |= p[i];
    }
    return acc == 0;
}

#define CHECK(cond, ...)                                     \
    do {                                                     \
        if (!(cond)) {                                       \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
            fprintf(stderr, __VA_ARGS__);                    \
            fprintf(stderr, "\n");                           \
            return 1;                                        \
        }                                                    \
    } while (0)

#endif
