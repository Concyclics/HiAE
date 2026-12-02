/*
 * Randomized functional tests across every available backend:
 *  - all backends produce identical ciphertexts and tags;
 *  - the low-level API with arbitrary 16-byte-aligned splits, and the
 *    streaming API with arbitrary chunks, agree with the one-shot API;
 *  - in-place operation; MAC mode; tampering is rejected and the output cleared.
 * Lengths cover the tails and the bulk-path thresholds (256-byte loop, AES-NI
 * scheduled open at 256 or 1024 and staged seal at 2048).
 */
#if defined(__linux__) && !defined(_DEFAULT_SOURCE)
#    define _DEFAULT_SOURCE
#endif
#include "test_common.h"
#if defined(__unix__) || defined(__APPLE__)
#    include <sys/mman.h>
#    include <unistd.h>
#    if !defined(MAP_ANONYMOUS) && defined(MAP_ANON)
#        define MAP_ANONYMOUS MAP_ANON
#    endif
#endif

enum { MAXLEN = 70000, MAXAD = 1100 };

static uint8_t key[HIAE_KEYBYTES], nonce[HIAE_NONCEBYTES], ad[MAXAD];
static uint8_t msg[MAXLEN], ref_ct[MAXLEN], ct[MAXLEN], pt[MAXLEN];
static uint8_t ref_tag[HIAE_MACBYTES];

static int impls[TEST_MAX_TARGETS], num_impls;

#ifdef MAP_ANONYMOUS
/* Place AD and the in-place payload immediately before inaccessible pages.
 * A vector load or store beyond a caller's last byte then faults. */
static int
check_guarded_tails(void)
{
    static const size_t prefixes[] = { 0, 16, 48, 64, 128, 240, 256, 512, 768, 1024 };
    long page = sysconf(_SC_PAGESIZE);
    CHECK(page > MAXAD, "unexpected page size %ld", page);
    size_t span = (size_t) page;
    uint8_t *region = mmap(NULL, 4 * span, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(region != MAP_FAILED, "mmap failed");
    CHECK(mprotect(region + span, span, PROT_NONE) == 0 &&
          mprotect(region + 3 * span, span, PROT_NONE) == 0, "mprotect failed");
    test_fill(ad, MAXAD);
    test_fill(msg, MAXAD);
    for (size_t i = 0; i < sizeof prefixes / sizeof prefixes[0]; i++) {
        for (size_t tail = 0; tail < 16; tail++) {
            size_t n = prefixes[i] + tail;
            uint8_t *guarded_ad = region + span - n;
            uint8_t *payload = region + 3 * span - n;
            uint8_t tag[HIAE_MACBYTES];
            memcpy(guarded_ad, ad, n);
            test_select_impl(impls[num_impls - 1]);
            HiAE_encrypt(key, nonce, msg, ref_ct, n, ad, n, ref_tag);
            for (int k = 0; k < num_impls; k++) {
                const char *name = TEST_IMPLS[impls[k]];
                test_select_impl(impls[k]);
                payload[-1] = 0xa5;
                memcpy(payload, msg, n);
                HiAE_encrypt(key, nonce, payload, payload, n, guarded_ad, n, tag);
                CHECK(memcmp(payload, ref_ct, n) == 0 && memcmp(tag, ref_tag, sizeof tag) == 0 &&
                      payload[-1] == 0xa5, "%s: guarded encrypt (%zu)", name, n);
                CHECK(HiAE_decrypt(key, nonce, payload, payload, n, guarded_ad, n, tag) == 0 &&
                      memcmp(payload, msg, n) == 0 && payload[-1] == 0xa5,
                      "%s: guarded decrypt (%zu)", name, n);
            }
        }
    }
    CHECK(munmap(region, 4 * span) == 0, "munmap failed");
    puts("Guard-page tests passed: 160 lengths on each available implementation");
    return 0;
}
#endif

/* Random cut points: multiples of 16, non-decreasing, within len. */
static void
random_splits(size_t len, size_t cuts[3])
{
    for (int i = 0; i < 3; i++) {
        cuts[i] = (size_t) (test_rand() % (len + 1)) & ~(size_t) 15;
    }
    for (int i = 0; i < 2; i++) {
        for (int j = i + 1; j < 3; j++) {
            if (cuts[j] < cuts[i]) {
                size_t t = cuts[i];
                cuts[i]  = cuts[j];
                cuts[j]  = t;
            }
        }
    }
}

static int
check_impl(const char *name, size_t n, size_t a)
{
    uint8_t tag[HIAE_MACBYTES];

    /* one-shot */
    HiAE_encrypt(key, nonce, msg, ct, n, ad, a, tag);
    CHECK(memcmp(ct, ref_ct, n) == 0 && memcmp(tag, ref_tag, HIAE_MACBYTES) == 0,
          "%s: one-shot output differs from %s (msg %zu, ad %zu)", name, TEST_IMPLS[impls[0]], n,
          a);
    CHECK(HiAE_decrypt(key, nonce, pt, ct, n, ad, a, tag) == 0 && memcmp(pt, msg, n) == 0,
          "%s: decrypt (msg %zu, ad %zu)", name, n, a);

    /* in place */
    memcpy(pt, msg, n);
    HiAE_encrypt(key, nonce, pt, pt, n, ad, a, tag);
    CHECK(memcmp(pt, ref_ct, n) == 0 && memcmp(tag, ref_tag, HIAE_MACBYTES) == 0,
          "%s: in-place encrypt (msg %zu)", name, n);
    CHECK(HiAE_decrypt(key, nonce, pt, pt, n, ad, a, tag) == 0 && memcmp(pt, msg, n) == 0,
          "%s: in-place decrypt (msg %zu)", name, n);

    /* low-level API with random block-aligned splits */
    size_t       mc[3], ac[3];
    HiAE_state_t st;
    random_splits(n, mc);
    random_splits(a, ac);
    HiAE_init(&st, key, nonce);
    HiAE_absorb(&st, ad, ac[0]);
    HiAE_absorb(&st, ad + ac[0], ac[1] - ac[0]);
    HiAE_absorb(&st, ad + ac[1], ac[2] - ac[1]);
    HiAE_absorb(&st, ad + ac[2], a - ac[2]);
    HiAE_enc(&st, ct, msg, mc[0]);
    HiAE_enc(&st, ct + mc[0], msg + mc[0], mc[1] - mc[0]);
    HiAE_enc(&st, ct + mc[1], msg + mc[1], mc[2] - mc[1]);
    HiAE_enc(&st, ct + mc[2], msg + mc[2], n - mc[2]);
    HiAE_finalize(&st, a, n, tag);
    CHECK(memcmp(ct, ref_ct, n) == 0 && memcmp(tag, ref_tag, HIAE_MACBYTES) == 0,
          "%s: low-level encryption (msg %zu, splits %zu/%zu/%zu)", name, n, mc[0], mc[1], mc[2]);
    HiAE_init(&st, key, nonce);
    HiAE_absorb(&st, ad, a);
    HiAE_dec(&st, pt, ref_ct, mc[0]);
    HiAE_dec(&st, pt + mc[0], ref_ct + mc[0], mc[1] - mc[0]);
    HiAE_dec(&st, pt + mc[1], ref_ct + mc[1], mc[2] - mc[1]);
    HiAE_dec(&st, pt + mc[2], ref_ct + mc[2], n - mc[2]);
    HiAE_finalize(&st, a, n, tag);
    CHECK(memcmp(pt, msg, n) == 0 && memcmp(tag, ref_tag, HIAE_MACBYTES) == 0,
          "%s: low-level decryption (msg %zu)", name, n);

    /* streaming API with random chunk sizes */
    HiAE_stream_state_t s;
    size_t              pos, step;
    HiAE_stream_init(&s, key, nonce);
    for (pos = 0; pos < a; pos += step) {
        step = 1 + (size_t) (test_rand() % 70);
        step = step > a - pos ? a - pos : step;
        HiAE_stream_absorb(&s, ad + pos, step);
    }
    for (pos = 0; pos < n; pos += step) {
        step = (test_rand() & 1) ? 1 + (size_t) (test_rand() % 40) : (size_t) (test_rand() % 3000);
        step = step > n - pos ? n - pos : step;
        HiAE_stream_encrypt(&s, ct + pos, msg + pos, step);
    }
    HiAE_stream_finalize(&s, tag);
    CHECK(memcmp(ct, ref_ct, n) == 0 && memcmp(tag, ref_tag, HIAE_MACBYTES) == 0,
          "%s: streaming encryption (msg %zu)", name, n);
    HiAE_stream_init(&s, key, nonce);
    HiAE_stream_absorb(&s, ad, a);
    for (pos = 0; pos < n; pos += step) {
        step = 1 + (size_t) (test_rand() % 600);
        step = step > n - pos ? n - pos : step;
        HiAE_stream_decrypt(&s, pt + pos, ref_ct + pos, step);
    }
    CHECK(HiAE_stream_verify(&s, ref_tag) == 0 && memcmp(pt, msg, n) == 0,
          "%s: streaming decryption (msg %zu)", name, n);

    /* MAC mode equals the tag of an empty message */
    if (n == 0) {
        HiAE_mac(key, nonce, ad, a, tag);
        CHECK(memcmp(tag, ref_tag, HIAE_MACBYTES) == 0, "%s: mac (ad %zu)", name, a);
    }

    /* tampering */
    if (n > 0) {
        size_t  i   = (size_t) (test_rand() % n);
        uint8_t bit = (uint8_t) (1u << (test_rand() % 8));
        memcpy(ct, ref_ct, n);
        ct[i] ^= bit;
        CHECK(HiAE_decrypt(key, nonce, pt, ct, n, ad, a, ref_tag) == -1 && test_all_zero(pt, n),
              "%s: modified ciphertext accepted (msg %zu, byte %zu)", name, n, i);
    }
    if (a > 0) {
        size_t i = (size_t) (test_rand() % a);
        ad[i] ^= 1;
        int r = HiAE_decrypt(key, nonce, pt, ref_ct, n, ad, a, ref_tag);
        ad[i] ^= 1;
        CHECK(r == -1 && test_all_zero(pt, n), "%s: modified AD accepted (ad %zu)", name, a);
    }
    return 0;
}

static int
run_case(size_t n, size_t a)
{
    test_fill(key, sizeof key);
    test_fill(nonce, sizeof nonce);
    test_fill(ad, a);
    test_fill(msg, n);
    test_select_impl(impls[0]);
    HiAE_encrypt(key, nonce, msg, ref_ct, n, ad, a, ref_tag);
    for (int k = 0; k < num_impls; k++) {
        test_select_impl(impls[k]);
        if (check_impl(TEST_IMPLS[impls[k]], n, a) != 0)
            return 1;
    }
    return 0;
}

int
main(void)
{
    static const size_t edges[] = { 1008, 1024, 1040, 1279, 1280, 2032, 2047, 2048, 2049, 2064,
                                    4095, 4096, 4097, 8192, 16384, 65536, 65537 };
    size_t              cases   = 0;

    for (int k = 0; k < TEST_NUM_IMPLS; k++) {
        if (test_select_impl(k) == 0)
            impls[num_impls++] = k;
    }
    if (num_impls == 0) {
        fprintf(stderr, "FAIL: no implementation available\n");
        return 1;
    }
    printf("Implementations (uarch %s):", hiae_uarch_name());
    for (int k = 0; k < num_impls; k++)
        printf(" [%s]", TEST_IMPLS[impls[k]]);
    printf("\n");

    for (size_t n = 0; n <= 600; n++, cases++) {
        if (run_case(n, (size_t) (test_rand() % 300)) != 0)
            return 1;
    }
    for (size_t a = 0; a <= 600; a += 7, cases++) {
        if (run_case((size_t) (test_rand() % 64), a) != 0)
            return 1;
    }
    for (size_t e = 0; e < sizeof edges / sizeof edges[0]; e++) {
        for (int d = -17; d <= 17; d += 17, cases++) {
            size_t n = edges[e] + (size_t) d;
            if (run_case(n > MAXLEN ? MAXLEN : n, (size_t) (test_rand() % MAXAD)) != 0)
                return 1;
        }
    }
    for (int r = 0; r < 300; r++, cases++) {
        if (run_case((size_t) (test_rand() % MAXLEN), (size_t) (test_rand() % MAXAD)) != 0)
            return 1;
    }
#ifdef MAP_ANONYMOUS
    if (check_guarded_tails() != 0)
        return 1;
#endif
    HiAE_force_implementation(NULL);
    printf("Functional tests passed: %zu cases on %d implementation(s)\n", cases, num_impls);
    return 0;
}
