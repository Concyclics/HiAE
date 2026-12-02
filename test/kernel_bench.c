/*
 * Kernel-level HiAE benchmark: one backend / assembly kernel set, five modes,
 * many lengths, repeated rounds, medians. On Linux it also reads user-mode
 * cycles and retired instructions through perf_event_open when permitted.
 *
 *   hiae_bench --list
 *   hiae_bench [--impl NAME] [--kernel NAME|intrin] [--modes enc,dec,seal,open,mac]
 *              [--sizes 16,64,...] [--ad N] [--rounds N] [--ms T] [--csv]
 *
 * Modes (every message is independent):
 *   enc   HiAE_init + HiAE_enc         (no AD, no tag)
 *   dec   HiAE_init + HiAE_dec
 *   seal  HiAE_encrypt with --ad bytes of AD (default 48) and a tag
 *   open  HiAE_decrypt of a valid message and tag
 *   mac   HiAE_mac over the message
 * Pin the process yourself (taskset -c N). Rounds rotate the mode order.
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#    define _GNU_SOURCE
#endif
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#    define _POSIX_C_SOURCE 200809L
#endif
#include "test_common.h"

#include <time.h>
#if defined(__linux__)
#    include <linux/perf_event.h>
#    include <sys/ioctl.h>
#    include <sys/syscall.h>
#    include <unistd.h>
#endif

enum { MODE_ENC, MODE_DEC, MODE_SEAL, MODE_OPEN, MODE_MAC, NUM_MODES };
static const char *const MODE_NAMES[NUM_MODES] = { "enc", "dec", "seal", "open", "mac" };

#define MAX_SIZES  64
#define MAX_ROUNDS 64
#define MAX_LEN    (1u << 20)
#define MAX_AD     4096

static uint8_t          key[HIAE_KEYBYTES], nonce[HIAE_NONCEBYTES], ad[MAX_AD];
static uint8_t         *plain, *raw, *sealed, *output, good_tag[HIAE_MACBYTES];
static size_t           ad_len = 48;
static volatile uint8_t sink;

static double
now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double) ts.tv_sec + 1e-9 * (double) ts.tv_nsec;
}

/* ---- hardware counters (Linux, user mode) ---- */
static int cyc_fd = -1;
#if defined(__linux__)
static int ins_fd = -1;
#endif

#if defined(__linux__)
static int
perf_open(uint64_t config)
{
    struct perf_event_attr a;
    memset(&a, 0, sizeof a);
    a.type           = PERF_TYPE_HARDWARE;
    a.size           = sizeof a;
    a.config         = config;
    a.exclude_kernel = 1;
    a.exclude_hv     = 1;
    return (int) syscall(SYS_perf_event_open, &a, 0, -1, -1, 0);
}
static uint64_t
perf_read(int fd)
{
    uint64_t v = 0;
    if (fd < 0 || read(fd, &v, sizeof v) != (ssize_t) sizeof v)
        return 0;
    return v;
}
#endif

static void
counters_open(void)
{
#if defined(__linux__)
    cyc_fd = perf_open(PERF_COUNT_HW_CPU_CYCLES);
    ins_fd = perf_open(PERF_COUNT_HW_INSTRUCTIONS);
#endif
}

static void
counters_read(uint64_t *cyc, uint64_t *ins)
{
#if defined(__linux__)
    *cyc = perf_read(cyc_fd);
    *ins = perf_read(ins_fd);
#else
    *cyc = *ins = 0;
#endif
}

/* ---- workload ---- */
static void
batch(int mode, size_t n, uint64_t calls)
{
    HiAE_state_t s;
    uint8_t      tag[HIAE_MACBYTES] = { 0 };
    int          err                = 0;
    for (uint64_t i = 0; i < calls; i++) {
        switch (mode) {
        case MODE_ENC:
            HiAE_init(&s, key, nonce);
            HiAE_enc(&s, output, plain, n);
            break;
        case MODE_DEC:
            HiAE_init(&s, key, nonce);
            HiAE_dec(&s, output, raw, n);
            break;
        case MODE_SEAL:
            err |= HiAE_encrypt(key, nonce, plain, output, n, ad, ad_len, tag);
            break;
        case MODE_OPEN:
            err |= HiAE_decrypt(key, nonce, output, sealed, n, ad, ad_len, good_tag);
            break;
        default:
            err |= HiAE_mac(key, nonce, plain, n, tag);
            break;
        }
    }
    if (err) {
        fprintf(stderr, "%s failed for length %zu\n", MODE_NAMES[mode], n);
        exit(1);
    }
    sink ^= (uint8_t) (tag[0] ^ (n ? output[n - 1] : 0));
}

/* Prepares raw / sealed inputs for length n and checks round trips. */
static void
prepare(size_t n)
{
    HiAE_state_t s;
    uint8_t      t1[HIAE_MACBYTES], t2[HIAE_MACBYTES];
    HiAE_init(&s, key, nonce);
    HiAE_enc(&s, raw, plain, n);
    HiAE_init(&s, key, nonce);
    HiAE_dec(&s, output, raw, n);
    if (memcmp(plain, output, n) != 0) {
        fprintf(stderr, "enc/dec round trip failed (%zu)\n", n);
        exit(1);
    }
    if (HiAE_encrypt(key, nonce, plain, sealed, n, ad, ad_len, good_tag) != 0 ||
        HiAE_decrypt(key, nonce, output, sealed, n, ad, ad_len, good_tag) != 0 ||
        memcmp(plain, output, n) != 0) {
        fprintf(stderr, "seal/open round trip failed (%zu)\n", n);
        exit(1);
    }
    if (HiAE_mac(key, nonce, plain, n, t1) != 0 ||
        HiAE_mac(key, nonce, plain, n, t2) != 0 || memcmp(t1, t2, sizeof t1) != 0) {
        fprintf(stderr, "mac failed (%zu)\n", n);
        exit(1);
    }
}

typedef struct {
    double gbps, cpb, ipb, ns;
} sample_t;

static sample_t
measure(int mode, size_t n, double target_s)
{
    uint64_t calls = 4;
    double   t;
    for (;;) {
        t = now_s();
        batch(mode, n, calls);
        t = now_s() - t;
        if (t >= target_s / 8 || calls > (1ull << 40))
            break;
        calls *= 4;
    }
    calls = (uint64_t) ((double) calls * target_s / (t > 1e-9 ? t : 1e-9)) + 1;
    uint64_t c0, i0, c1, i1;
    counters_read(&c0, &i0);
    t = now_s();
    batch(mode, n, calls);
    t = now_s() - t;
    counters_read(&c1, &i1);
    double   bytes = (double) (n ? n : 1) * (double) calls;
    sample_t r;
    r.gbps = (double) n * 8.0 * (double) calls / t / 1e9;
    r.ns   = t * 1e9 / (double) calls;
    r.cpb  = c1 > c0 ? (double) (c1 - c0) / bytes : -1;
    r.ipb  = i1 > i0 ? (double) (i1 - i0) / bytes : -1;
    return r;
}

static int
cmp_double(const void *a, const void *b)
{
    double x = *(const double *) a, y = *(const double *) b;
    return (x > y) - (x < y);
}
static double
median(double *v, int n)
{
    qsort(v, (size_t) n, sizeof *v, cmp_double);
    return n % 2 ? v[n / 2] : 0.5 * (v[n / 2 - 1] + v[n / 2]);
}

static size_t
parse_list(const char *s, size_t *out, size_t max)
{
    size_t n = 0;
    while (*s && n < max) {
        char *end;
        out[n++] = (size_t) strtoull(s, &end, 0);
        if (end == s)
            break;
        s = *end == ',' ? end + 1 : end;
    }
    return n;
}

int
main(int argc, char **argv)
{
    static const size_t default_sizes[] = { 16, 64, 255, 256, 257, 512, 1024, 4096, 16384, 65536 };
    size_t              sizes[MAX_SIZES];
    size_t              num_sizes = sizeof default_sizes / sizeof default_sizes[0];
    int                 modes[NUM_MODES], num_modes = 0;
    int                 rounds = 5, csv = 0, list = 0;
    double              target_s = 0.02;

    memcpy(sizes, default_sizes, sizeof default_sizes);
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--list") == 0) {
            list = 1;
        } else if (strcmp(a, "--csv") == 0) {
            csv = 1;
        } else if (strcmp(a, "--impl") == 0 && i + 1 < argc) {
            if (HiAE_force_implementation(argv[++i]) != 0) {
                fprintf(stderr, "implementation '%s' is not available\n", argv[i]);
                return 2;
            }
        } else if (strcmp(a, "--kernel") == 0 && i + 1 < argc) {
            if (hiae_force_kernel(argv[++i]) != 0) {
                fprintf(stderr, "kernel '%s' is not available for backend %s\n", argv[i],
                        HiAE_get_implementation_name());
                return 2;
            }
        } else if (strcmp(a, "--modes") == 0 && i + 1 < argc) {
            const char *s = argv[++i];
            for (int m = 0; m < NUM_MODES; m++) {
                const char *p = strstr(s, MODE_NAMES[m]);
                size_t      l = strlen(MODE_NAMES[m]);
                if (p && (p == s || p[-1] == ',') && (p[l] == 0 || p[l] == ','))
                    modes[num_modes++] = m;
            }
        } else if (strcmp(a, "--sizes") == 0 && i + 1 < argc) {
            num_sizes = parse_list(argv[++i], sizes, MAX_SIZES);
        } else if (strcmp(a, "--ad") == 0 && i + 1 < argc) {
            ad_len = (size_t) strtoull(argv[++i], NULL, 0);
        } else if (strcmp(a, "--rounds") == 0 && i + 1 < argc) {
            rounds = atoi(argv[++i]);
        } else if (strcmp(a, "--ms") == 0 && i + 1 < argc) {
            target_s = atof(argv[++i]) / 1000.0;
        } else {
            fprintf(stderr,
                    "usage: %s [--list] [--impl NAME] [--kernel NAME|intrin] "
                    "[--modes enc,dec,seal,open,mac] [--sizes a,b,...] [--ad N] [--rounds N] "
                    "[--ms T] [--csv]\n",
                    argv[0]);
            return 2;
        }
    }
    if (list) {
        int n = test_targets();
        printf("uarch %s, default %s/%s\n", hiae_uarch_name(), HiAE_get_implementation_name(),
               hiae_kernel_name());
        for (int k = 0; k < n; k++)
            printf("  %s\n", TEST_IMPLS[k]);
        return 0;
    }
    if (num_modes == 0) {
        for (int m = 0; m < NUM_MODES; m++)
            modes[num_modes++] = m;
    }
    if (rounds < 1 || rounds > MAX_ROUNDS || ad_len > MAX_AD) {
        fprintf(stderr, "bad --rounds or --ad\n");
        return 2;
    }
    for (size_t s = 0; s < num_sizes; s++) {
        if (sizes[s] > MAX_LEN) {
            fprintf(stderr, "length %zu exceeds %u\n", sizes[s], MAX_LEN);
            return 2;
        }
    }
    plain  = malloc(MAX_LEN);
    raw    = malloc(MAX_LEN);
    sealed = malloc(MAX_LEN);
    output = malloc(MAX_LEN);
    if (!plain || !raw || !sealed || !output)
        return 1;
    for (size_t i = 0; i < MAX_LEN; i++)
        plain[i] = (uint8_t) (i * 7 + 13);
    for (size_t i = 0; i < sizeof key; i++)
        key[i] = (uint8_t) (i * 3 + 1);
    for (size_t i = 0; i < sizeof nonce; i++)
        nonce[i] = (uint8_t) (i * 5 + 2);
    for (size_t i = 0; i < MAX_AD; i++)
        ad[i] = (uint8_t) (i * 11 + 3);
    counters_open();

    printf("# impl %s kernel %s uarch %s ad %zu rounds %d ms %.1f counters %s\n",
           HiAE_get_implementation_name(), hiae_kernel_name(), hiae_uarch_name(), ad_len, rounds,
           target_s * 1e3, cyc_fd >= 0 ? "cycles:u,instructions:u" : "none");

    static sample_t res[MAX_SIZES][NUM_MODES][MAX_ROUNDS];
    for (int r = 0; r < rounds; r++) {
        for (size_t s = 0; s < num_sizes; s++) {
            prepare(sizes[s]);
            for (int j = 0; j < num_modes; j++) {
                int m          = modes[(j + r) % num_modes];
                res[s][m][r]   = measure(m, sizes[s], target_s);
                if (csv) {
                    printf("ROW,%s,%s,%s,%zu,%d,%.4f,%.2f,%.4f,%.4f\n",
                           HiAE_get_implementation_name(), hiae_kernel_name(), MODE_NAMES[m],
                           sizes[s], r, res[s][m][r].gbps, res[s][m][r].ns, res[s][m][r].cpb,
                           res[s][m][r].ipb);
                }
            }
        }
    }
    /* Summary: median Gbit/s, and median cycles/byte when counters work. */
    printf("%8s", "bytes");
    for (int j = 0; j < num_modes; j++)
        printf(" %9s", MODE_NAMES[modes[j]]);
    if (cyc_fd >= 0) {
        for (int j = 0; j < num_modes; j++)
            printf(" %8s", "c/B");
    }
    printf("   (Gbit/s median of %d)\n", rounds);
    for (size_t s = 0; s < num_sizes; s++) {
        double v[MAX_ROUNDS];
        printf("%8zu", sizes[s]);
        for (int j = 0; j < num_modes; j++) {
            for (int r = 0; r < rounds; r++)
                v[r] = res[s][modes[j]][r].gbps;
            printf(" %9.2f", median(v, rounds));
        }
        if (cyc_fd >= 0) {
            for (int j = 0; j < num_modes; j++) {
                for (int r = 0; r < rounds; r++)
                    v[r] = res[s][modes[j]][r].cpb;
                printf(" %8.3f", median(v, rounds));
            }
        }
        printf("\n");
    }
    free(plain);
    free(raw);
    free(sealed);
    free(output);
    return 0;
}
