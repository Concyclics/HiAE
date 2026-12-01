/*
 * Shared tail of every backend translation unit.
 *
 * A backend defines DATA128b, HIAE_IMPL_NAME, HIAE_IMPL_SYMBOL and these
 * static functions on an aligned array of STATE words, then includes this
 * header once:
 *
 *   hiae_core_init(DATA128b *S, const uint8_t *key, const uint8_t *nonce)
 *   hiae_core_absorb(DATA128b *S, const uint8_t *ad, size_t len)
 *   hiae_core_enc(DATA128b *S, uint8_t *ci, const uint8_t *mi, size_t size)
 *   hiae_core_dec(DATA128b *S, uint8_t *mi, const uint8_t *ci, size_t size)
 *   hiae_core_finalize(DATA128b *S, uint64_t ad_len, uint64_t msg_len, uint8_t *tag)
 *   hiae_core_enc_partial(const DATA128b *S, uint8_t *ci, const uint8_t *mi, size_t size)
 *   hiae_core_dec_partial(const DATA128b *S, uint8_t *mi, const uint8_t *ci, size_t size)
 *
 * The low-level API works on a local aligned copy of the caller's
 * HiAE_state_t. A backend whose DATA128b may alias bytes (x86 __m128i) can
 * define HIAE_STATE_INPLACE to use a 16-byte-aligned caller state directly,
 * which avoids two 256-byte copies per call. The one-shot functions keep the
 * state in a local array for the whole message.
 */

#ifndef HIAE_IMPL_NAME
#    error "HIAE_IMPL_NAME must be defined before including HiAE_impl_template.h"
#endif

typedef char hiae_state_size_check[(sizeof(DATA128b) * STATE == sizeof(HiAE_state_t)) ? 1 : -1];

#define HIAE_LOCAL_STATE(S) HIAE_ALIGN(16) DATA128b S[STATE]

#ifdef HIAE_STATE_INPLACE
#    define HIAE_INPLACE(st) ((((uintptr_t) (st)->opaque) & 15U) == 0)
#    define HIAE_STATE_PTR(st) ((DATA128b *) (void *) (st)->opaque)
#else
#    define HIAE_INPLACE(st)   0
#    define HIAE_STATE_PTR(st) ((DATA128b *) NULL)
#endif

static void
impl_init(HiAE_state_t *st, const uint8_t *key, const uint8_t *nonce)
{
    if (HIAE_INPLACE(st)) {
        hiae_core_init(HIAE_STATE_PTR(st), key, nonce);
        return;
    }
    HIAE_LOCAL_STATE(S);
    hiae_core_init(S, key, nonce);
    memcpy(st->opaque, S, sizeof S);
}

static void
impl_absorb(HiAE_state_t *st, const uint8_t *ad, size_t len)
{
    if (len == 0)
        return;
    if (HIAE_INPLACE(st)) {
        hiae_core_absorb(HIAE_STATE_PTR(st), ad, len);
        return;
    }
    HIAE_LOCAL_STATE(S);
    memcpy(S, st->opaque, sizeof S);
    hiae_core_absorb(S, ad, len);
    memcpy(st->opaque, S, sizeof S);
}

static void
impl_finalize(HiAE_state_t *st, uint64_t ad_len, uint64_t msg_len, uint8_t *tag)
{
    if (HIAE_INPLACE(st)) {
        hiae_core_finalize(HIAE_STATE_PTR(st), ad_len, msg_len, tag);
        return;
    }
    HIAE_LOCAL_STATE(S);
    memcpy(S, st->opaque, sizeof S);
    hiae_core_finalize(S, ad_len, msg_len, tag);
    memcpy(st->opaque, S, sizeof S);
}

static int
impl_verify(HiAE_state_t *st, uint64_t ad_len, uint64_t msg_len, const uint8_t *tag)
{
    uint8_t computed[HIAE_MACBYTES];
    impl_finalize(st, ad_len, msg_len, computed);
    int ret = hiae_constant_time_compare(computed, tag, HIAE_MACBYTES);
    hiae_memzero(computed, sizeof computed);
    return ret;
}

static void
impl_enc(HiAE_state_t *st, uint8_t *ci, const uint8_t *mi, size_t size)
{
    if (size == 0)
        return;
    if (HIAE_INPLACE(st)) {
        hiae_core_enc(HIAE_STATE_PTR(st), ci, mi, size);
        return;
    }
    HIAE_LOCAL_STATE(S);
    memcpy(S, st->opaque, sizeof S);
    hiae_core_enc(S, ci, mi, size);
    memcpy(st->opaque, S, sizeof S);
}

static void
impl_dec(HiAE_state_t *st, uint8_t *mi, const uint8_t *ci, size_t size)
{
    if (size == 0)
        return;
    if (HIAE_INPLACE(st)) {
        hiae_core_dec(HIAE_STATE_PTR(st), mi, ci, size);
        return;
    }
    HIAE_LOCAL_STATE(S);
    memcpy(S, st->opaque, sizeof S);
    hiae_core_dec(S, mi, ci, size);
    memcpy(st->opaque, S, sizeof S);
}

static void
impl_enc_partial_noupdate(HiAE_state_t *st, uint8_t *ci, const uint8_t *mi, size_t size)
{
    if (size == 0)
        return;
    if (HIAE_INPLACE(st)) {
        hiae_core_enc_partial(HIAE_STATE_PTR(st), ci, mi, size);
        return;
    }
    HIAE_LOCAL_STATE(S);
    memcpy(S, st->opaque, sizeof S);
    hiae_core_enc_partial(S, ci, mi, size);
}

static void
impl_dec_partial_noupdate(HiAE_state_t *st, uint8_t *mi, const uint8_t *ci, size_t size)
{
    if (size == 0)
        return;
    if (HIAE_INPLACE(st)) {
        hiae_core_dec_partial(HIAE_STATE_PTR(st), mi, ci, size);
        return;
    }
    HIAE_LOCAL_STATE(S);
    memcpy(S, st->opaque, sizeof S);
    hiae_core_dec_partial(S, mi, ci, size);
}

static int
impl_encrypt(const uint8_t *key, const uint8_t *nonce, const uint8_t *msg, uint8_t *ct,
             size_t msg_len, const uint8_t *ad, size_t ad_len, uint8_t *tag)
{
    HIAE_LOCAL_STATE(S);
    hiae_core_init(S, key, nonce);
    if (ad_len)
        hiae_core_absorb(S, ad, ad_len);
    if (msg_len)
        hiae_core_enc(S, ct, msg, msg_len);
    hiae_core_finalize(S, ad_len, msg_len, tag);
    return 0;
}

static int
impl_decrypt(const uint8_t *key, const uint8_t *nonce, uint8_t *msg, const uint8_t *ct,
             size_t ct_len, const uint8_t *ad, size_t ad_len, const uint8_t *tag)
{
    HIAE_LOCAL_STATE(S);
    uint8_t computed[HIAE_MACBYTES];
    hiae_core_init(S, key, nonce);
    if (ad_len)
        hiae_core_absorb(S, ad, ad_len);
    if (ct_len)
        hiae_core_dec(S, msg, ct, ct_len);
    hiae_core_finalize(S, ad_len, ct_len, computed);
    int ret = hiae_constant_time_compare(computed, tag, HIAE_MACBYTES);
    hiae_memzero(computed, sizeof computed);
    if (ret != 0 && ct_len) {
        /* Never release unauthenticated plaintext. */
        hiae_memzero(msg, ct_len);
    }
    return ret;
}

static int
impl_mac(const uint8_t *key, const uint8_t *nonce, const uint8_t *data, size_t data_len,
         uint8_t *tag)
{
    HIAE_LOCAL_STATE(S);
    hiae_core_init(S, key, nonce);
    if (data_len)
        hiae_core_absorb(S, data, data_len);
    hiae_core_finalize(S, data_len, 0, tag);
    return 0;
}

const HiAE_impl_t HIAE_IMPL_SYMBOL = { .name                 = HIAE_IMPL_NAME,
                                       .init                 = impl_init,
                                       .absorb               = impl_absorb,
                                       .finalize             = impl_finalize,
                                       .verify               = impl_verify,
                                       .enc                  = impl_enc,
                                       .dec                  = impl_dec,
                                       .enc_partial_noupdate = impl_enc_partial_noupdate,
                                       .dec_partial_noupdate = impl_dec_partial_noupdate,
                                       .encrypt              = impl_encrypt,
                                       .decrypt              = impl_decrypt,
                                       .mac                  = impl_mac };
