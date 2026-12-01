/*
 * Streaming API edge cases: every chunking pattern of a short message, AD-only
 * and empty streams, and tag rejection, compared with the one-shot API.
 */
#include "test_common.h"

static int
stream_patterns(void)
{
    uint8_t key[HIAE_KEYBYTES], nonce[HIAE_NONCEBYTES], ad[45], msg[77];
    uint8_t ref_ct[sizeof msg], ct[sizeof msg], pt[sizeof msg];
    uint8_t ref_tag[HIAE_MACBYTES], tag[HIAE_MACBYTES];

    test_fill(key, sizeof key);
    test_fill(nonce, sizeof nonce);
    test_fill(ad, sizeof ad);
    test_fill(msg, sizeof msg);
    HiAE_encrypt(key, nonce, msg, ref_ct, sizeof msg, ad, sizeof ad, ref_tag);

    /* constant chunk sizes 1..40 for AD and message */
    for (size_t c = 1; c <= 40; c++) {
        HiAE_stream_state_t s;
        HiAE_stream_init(&s, key, nonce);
        for (size_t p = 0; p < sizeof ad; p += c)
            HiAE_stream_absorb(&s, ad + p, p + c > sizeof ad ? sizeof ad - p : c);
        for (size_t p = 0; p < sizeof msg; p += c)
            HiAE_stream_encrypt(&s, ct + p, msg + p, p + c > sizeof msg ? sizeof msg - p : c);
        HiAE_stream_finalize(&s, tag);
        CHECK(memcmp(ct, ref_ct, sizeof msg) == 0 && memcmp(tag, ref_tag, sizeof tag) == 0,
              "encryption with %zu-byte chunks", c);

        HiAE_stream_init(&s, key, nonce);
        for (size_t p = 0; p < sizeof ad; p += c)
            HiAE_stream_absorb(&s, ad + p, p + c > sizeof ad ? sizeof ad - p : c);
        for (size_t p = 0; p < sizeof msg; p += c)
            HiAE_stream_decrypt(&s, pt + p, ref_ct + p, p + c > sizeof msg ? sizeof msg - p : c);
        CHECK(HiAE_stream_verify(&s, ref_tag) == 0 && memcmp(pt, msg, sizeof msg) == 0,
              "decryption with %zu-byte chunks", c);
    }

    /* zero-length calls are no-ops */
    {
        HiAE_stream_state_t s;
        HiAE_stream_init(&s, key, nonce);
        HiAE_stream_absorb(&s, ad, 0);
        HiAE_stream_absorb(&s, ad, sizeof ad);
        HiAE_stream_absorb(&s, ad, 0);
        HiAE_stream_encrypt(&s, ct, msg, 0);
        HiAE_stream_encrypt(&s, ct, msg, 5);
        HiAE_stream_encrypt(&s, ct + 5, msg + 5, 0);
        HiAE_stream_encrypt(&s, ct + 5, msg + 5, sizeof msg - 5);
        HiAE_stream_finalize(&s, tag);
        CHECK(memcmp(ct, ref_ct, sizeof msg) == 0 && memcmp(tag, ref_tag, sizeof tag) == 0,
              "zero-length chunks");
    }

    /* empty stream and AD-only stream */
    {
        HiAE_stream_state_t s;
        HiAE_encrypt(key, nonce, NULL, NULL, 0, NULL, 0, ref_tag);
        HiAE_stream_init(&s, key, nonce);
        HiAE_stream_finalize(&s, tag);
        CHECK(memcmp(tag, ref_tag, sizeof tag) == 0, "empty stream");
        HiAE_stream_init(&s, key, nonce);
        CHECK(HiAE_stream_verify(&s, ref_tag) == 0, "empty stream verify");

        HiAE_mac(key, nonce, ad, sizeof ad, ref_tag);
        HiAE_stream_init(&s, key, nonce);
        HiAE_stream_absorb(&s, ad, 20);
        HiAE_stream_absorb(&s, ad + 20, sizeof ad - 20);
        HiAE_stream_finalize(&s, tag);
        CHECK(memcmp(tag, ref_tag, sizeof tag) == 0, "AD-only stream");
    }

    /* a wrong tag is rejected */
    {
        HiAE_stream_state_t s;
        HiAE_encrypt(key, nonce, msg, ref_ct, sizeof msg, ad, sizeof ad, ref_tag);
        ref_tag[15] ^= 1;
        HiAE_stream_init(&s, key, nonce);
        HiAE_stream_absorb(&s, ad, sizeof ad);
        HiAE_stream_decrypt(&s, pt, ref_ct, sizeof msg);
        CHECK(HiAE_stream_verify(&s, ref_tag) == -1, "wrong tag accepted");
    }
    return 0;
}

int
main(void)
{
    int tested = 0;
    for (int k = 0; k < TEST_NUM_IMPLS; k++) {
        if (test_select_impl(k) != 0)
            continue;
        if (stream_patterns() != 0) {
            fprintf(stderr, "  implementation: %s\n", TEST_IMPLS[k]);
            return 1;
        }
        tested++;
    }
    HiAE_force_implementation(NULL);
    printf("Streaming API tests passed on %d implementation(s)\n", tested);
    return tested > 0 ? 0 : 1;
}
