/*
 * Quick HiAE throughput test. For publication-grade numbers and comparisons
 * with other ciphers use bench/ (make benchmark).
 *
 *   perf_test [--impl NAME] [--kernel NAME|intrin] | --all
 */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#    define _POSIX_C_SOURCE 200809L /* clock_gettime */
#endif
#include "test_common.h"

#include <time.h>
#if defined(_WIN32)
#    include <windows.h>
#endif

static const size_t LENGTHS[] = { 16, 64, 256, 512, 1024, 2048, 4096, 8192, 16384, 65536 };
#define NUM_LENGTHS (sizeof LENGTHS / sizeof LENGTHS[0])
#define AD_LEN      48
#define TARGET_S    0.1

static double
now_s(void)
{
#if defined(_WIN32)
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double) c.QuadPart / (double) f.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double) ts.tv_sec + 1e-9 * (double) ts.tv_nsec;
#endif
}

enum { MODE_ENC, MODE_SEAL, MODE_OPEN, MODE_MAC, NUM_MODES };
static const char *MODE_NAMES[NUM_MODES] = { "encrypt", "seal", "open", "mac" };

static uint8_t          key[HIAE_KEYBYTES], nonce[HIAE_NONCEBYTES], ad[AD_LEN];
static uint8_t         *in, *out, *sealed, sealed_tag[HIAE_MACBYTES];
static volatile uint8_t sink;

static void
run(int mode, size_t len, uint64_t iters)
{
    uint8_t      tag[HIAE_MACBYTES] = { 0 };
    HiAE_state_t st;
    int          r = 0;
    for (uint64_t i = 0; i < iters; i++) {
        switch (mode) {
        case MODE_ENC: /* initialization + encryption, no AD, no tag */
            HiAE_init(&st, key, nonce);
            HiAE_enc(&st, out, in, len);
            break;
        case MODE_SEAL:
            r |= HiAE_encrypt(key, nonce, in, out, len, ad, AD_LEN, tag);
            break;
        case MODE_OPEN:
            r |= HiAE_decrypt(key, nonce, out, sealed, len, ad, AD_LEN, sealed_tag);
            break;
        default:
            r |= HiAE_mac(key, nonce, in, len, tag);
            break;
        }
    }
    if (r != 0) {
        fprintf(stderr, "%s failed\n", MODE_NAMES[mode]);
        exit(1);
    }
    sink ^= (uint8_t) (tag[0] ^ out[0]);
}

static double
gbps(int mode, size_t len)
{
    uint64_t iters = 1;
    double   t;
    run(mode, len, 1);
    for (;;) {
        double t0 = now_s();
        run(mode, len, iters);
        t = now_s() - t0;
        if (t >= 0.01)
            break;
        iters *= 4;
    }
    iters = (uint64_t) ((double) iters * TARGET_S / t) + 1;
    double best = 0;
    for (int rep = 0; rep < 3; rep++) {
        double t0 = now_s();
        run(mode, len, iters);
        t        = now_s() - t0;
        double g = (double) len * (double) iters * 8.0 / t / 1e9;
        best     = g > best ? g : best;
    }
    return best;
}

static void
bench_current(void)
{
    printf("\nImplementation: %s, kernel %s, uarch %s (Gbit/s, best of 3; AEAD with %d-byte AD)\n",
           HiAE_get_implementation_name(), hiae_kernel_name(), hiae_uarch_name(), AD_LEN);
    printf("%8s", "length");
    for (int m = 0; m < NUM_MODES; m++)
        printf(" %10s", MODE_NAMES[m]);
    printf("\n");
    for (size_t l = 0; l < NUM_LENGTHS; l++) {
        size_t len = LENGTHS[l];
        HiAE_encrypt(key, nonce, in, sealed, len, ad, AD_LEN, sealed_tag);
        printf("%8zu", len);
        for (int m = 0; m < NUM_MODES; m++)
            printf(" %10.2f", gbps(m, len));
        printf("\n");
        fflush(stdout);
    }
}

int
main(int argc, char **argv)
{
    const size_t max_len = LENGTHS[NUM_LENGTHS - 1];
    int          all     = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--all") == 0) {
            all = 1;
        } else if (strcmp(argv[i], "--impl") == 0 && i + 1 < argc) {
            if (HiAE_force_implementation(argv[++i]) != 0) {
                fprintf(stderr, "implementation '%s' is not available on this CPU\n", argv[i]);
                return 2;
            }
        } else if (strcmp(argv[i], "--kernel") == 0 && i + 1 < argc) {
            if (hiae_force_kernel(argv[++i]) != 0) {
                fprintf(stderr, "kernel '%s' is not available for this backend\n", argv[i]);
                return 2;
            }
        } else {
            fprintf(stderr, "usage: %s [--impl NAME] [--kernel NAME|intrin] | --all\n", argv[0]);
            return 2;
        }
    }
    in     = malloc(max_len);
    out    = malloc(max_len);
    sealed = malloc(max_len);
    if (!in || !out || !sealed)
        return 1;
    memset(key, 1, sizeof key);
    memset(nonce, 2, sizeof nonce);
    memset(ad, 3, sizeof ad);
    memset(in, 4, max_len);

    if (!all) {
        bench_current();
    } else {
        for (int k = 0; k < TEST_NUM_IMPLS; k++) {
            if (test_select_impl(k) == 0)
                bench_current();
        }
    }
    free(in);
    free(out);
    free(sealed);
    return 0;
}
