/*
 * ROTL40 known-answer tests (test/vectors/rotl40.h, generated from the
 * independent Python reference test/hiae_ref.py), run on every backend that
 * this CPU supports, through all three API levels.
 */
#include "test_common.h"
#include "vectors/rotl40.h"

enum { CAP = 8192 };

static int
check_vector(const char *impl, size_t idx, const kat_vector *v)
{
    static uint8_t ct[CAP], pt[CAP];
    uint8_t        tag[HIAE_MACBYTES];
    const size_t   n = v->msg_len, a = v->ad_len;

    CHECK(n <= CAP, "vector %zu too long", idx);

    /* all-at-once */
    CHECK(HiAE_encrypt(v->key, v->iv, v->msg, ct, n, v->ad, a, tag) == 0, "%s #%zu", impl, idx);
    CHECK(n == 0 || memcmp(ct, v->ct, n) == 0, "%s #%zu: ciphertext", impl, idx);
    CHECK(memcmp(tag, v->tag, HIAE_MACBYTES) == 0, "%s #%zu: tag", impl, idx);
    CHECK(HiAE_decrypt(v->key, v->iv, pt, v->ct, n, v->ad, a, v->tag) == 0, "%s #%zu: open", impl,
          idx);
    CHECK(n == 0 || memcmp(pt, v->msg, n) == 0, "%s #%zu: plaintext", impl, idx);
    if (n == 0) {
        CHECK(HiAE_mac(v->key, v->iv, v->ad, a, tag) == 0 &&
                  memcmp(tag, v->tag, HIAE_MACBYTES) == 0,
              "%s #%zu: mac", impl, idx);
    }

    /* a forged tag is rejected and the output is cleared */
    memcpy(tag, v->tag, HIAE_MACBYTES);
    tag[idx % HIAE_MACBYTES] ^= 0x80;
    memset(pt, 0xa5, n);
    CHECK(HiAE_decrypt(v->key, v->iv, pt, v->ct, n, v->ad, a, tag) == -1, "%s #%zu: forged tag",
          impl, idx);
    CHECK(test_all_zero(pt, n), "%s #%zu: unauthenticated plaintext released", impl, idx);

    /* low-level API, split at a multiple of 16 */
    HiAE_state_t st;
    size_t       as = (a / 2) & ~(size_t) 15, ms = (n / 2) & ~(size_t) 15;
    HiAE_init(&st, v->key, v->iv);
    HiAE_absorb(&st, v->ad, as);
    HiAE_absorb(&st, as ? v->ad + as : v->ad, a - as);
    HiAE_enc(&st, ct, v->msg, ms);
    HiAE_enc(&st, ct + ms, ms ? v->msg + ms : v->msg, n - ms);
    HiAE_finalize(&st, a, n, tag);
    CHECK((n == 0 || memcmp(ct, v->ct, n) == 0) && memcmp(tag, v->tag, HIAE_MACBYTES) == 0,
          "%s #%zu: low-level encryption", impl, idx);
    HiAE_init(&st, v->key, v->iv);
    HiAE_absorb(&st, v->ad, a);
    HiAE_dec(&st, pt, v->ct, ms);
    HiAE_dec(&st, pt + ms, ms ? v->ct + ms : v->ct, n - ms);
    HiAE_finalize(&st, a, n, tag);
    CHECK((n == 0 || memcmp(pt, v->msg, n) == 0) && memcmp(tag, v->tag, HIAE_MACBYTES) == 0,
          "%s #%zu: low-level decryption", impl, idx);

    /* streaming API, one byte at a time */
    HiAE_stream_state_t s;
    HiAE_stream_init(&s, v->key, v->iv);
    for (size_t i = 0; i < a; i++)
        HiAE_stream_absorb(&s, v->ad + i, 1);
    for (size_t i = 0; i < n; i++)
        HiAE_stream_encrypt(&s, ct + i, v->msg + i, 1);
    HiAE_stream_finalize(&s, tag);
    CHECK((n == 0 || memcmp(ct, v->ct, n) == 0) && memcmp(tag, v->tag, HIAE_MACBYTES) == 0,
          "%s #%zu: streaming encryption", impl, idx);
    HiAE_stream_init(&s, v->key, v->iv);
    HiAE_stream_absorb(&s, v->ad, a);
    for (size_t i = 0; i < n; i++)
        HiAE_stream_decrypt(&s, pt + i, v->ct + i, 1);
    CHECK(HiAE_stream_verify(&s, v->tag) == 0 && (n == 0 || memcmp(pt, v->msg, n) == 0),
          "%s #%zu: streaming decryption", impl, idx);
    return 0;
}

int
main(void)
{
    int tested = 0;

    if (HiAE_force_implementation("no such implementation") != -1) {
        fprintf(stderr, "FAIL: an unknown implementation name was accepted\n");
        return 1;
    }
    for (int k = 0; k < TEST_NUM_IMPLS; k++) {
        if (test_select_impl(k) != 0) {
            printf("  %-24s not available, skipped\n", TEST_IMPLS[k]);
            continue;
        }
        for (size_t i = 0; i < KAT_HIAE_ROTL40_COUNT; i++) {
            if (check_vector(TEST_IMPLS[k], i + 1, &KAT_HIAE_ROTL40[i]) != 0)
                return 1;
        }
        printf("  %-24s %d ROTL40 vectors passed\n", TEST_IMPLS[k], KAT_HIAE_ROTL40_COUNT);
        tested++;
    }
    HiAE_force_implementation(NULL);
    printf("ROTL40 known-answer tests passed on %d implementation(s); default: %s/%s (uarch %s)\n",
           tested, HiAE_get_implementation_name(), hiae_kernel_name(), hiae_uarch_name());
    return tested > 0 ? 0 : 1;
}
