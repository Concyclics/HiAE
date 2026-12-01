/* Helpers shared by the HiAE test programs. */
#ifndef HIAE_TEST_COMMON_H
#define HIAE_TEST_COMMON_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "HiAE.h"

/* Every backend name the library knows; unavailable ones are skipped. */
static const char *const TEST_IMPLS[] = { "VAES+AVX512", "AES-NI",   "AES-NI-SSE", "SSSE3-VPERM",
                                          "ARM SHA3",    "ARM NEON", "NEON-VPERM", "Software" };
#define TEST_NUM_IMPLS ((int) (sizeof TEST_IMPLS / sizeof TEST_IMPLS[0]))

/* Selects backend i; returns 0 if it is compiled in and supported by this CPU. */
static inline int
test_select_impl(int i)
{
    return HiAE_force_implementation(TEST_IMPLS[i]);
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
