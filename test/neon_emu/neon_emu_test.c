/*
 * Runs the ARM NEON, ARM SHA3 and NEON-VPERM backends on x86-64, compiled with the
 * stand-in arm_neon.h in this directory (SSE/AES-NI) and
 * -DHIAE_NEON_EMULATION. It checks the logic of the AArch64 code against the
 * ROTL40 known-answer vectors, through the one-shot and low-level entry
 * points; it does not exercise an ARM compiler or measure ARM speed.
 * Built and run by `make neon-emu`.
 */
#include <stdio.h>
#include <string.h>

#include "../../src/hiae/HiAE_internal.h"
#include "../vectors/rotl40.h"

static int
check(const HiAE_impl_t *impl)
{
    static uint8_t ct[8192], pt[8192];
    uint8_t        tag[HIAE_MACBYTES];
    for (size_t i = 0; i < KAT_HIAE_ROTL40_COUNT; i++) {
        const kat_vector *v = &KAT_HIAE_ROTL40[i];
        size_t            n = v->msg_len, a = v->ad_len, h = (n / 2) & ~(size_t) 15;
        HiAE_state_t      st;

        impl->encrypt(v->key, v->iv, v->msg, ct, n, v->ad, a, tag);
        int ok = (n == 0 || memcmp(ct, v->ct, n) == 0) && memcmp(tag, v->tag, sizeof tag) == 0;
        ok &= impl->decrypt(v->key, v->iv, pt, v->ct, n, v->ad, a, v->tag) == 0 &&
              (n == 0 || memcmp(pt, v->msg, n) == 0);
        tag[0] = (uint8_t) (v->tag[0] ^ 1);
        memcpy(tag + 1, v->tag + 1, sizeof tag - 1);
        ok &= impl->decrypt(v->key, v->iv, pt, v->ct, n, v->ad, a, tag) == -1;

        impl->init(&st, v->key, v->iv);
        impl->absorb(&st, v->ad, a);
        impl->enc(&st, ct, v->msg, h);
        if (n > h && (n - h) < 16) {
            impl->enc_partial_noupdate(&st, ct + h, v->msg + h, n - h);
            ok &= memcmp(ct + h, v->ct + h, n - h) == 0;
        }
        impl->enc(&st, ct + h, v->msg + h, n - h);
        ok &= impl->verify(&st, a, n, v->tag) == 0 && (n == 0 || memcmp(ct, v->ct, n) == 0);
        if (!ok) {
            fprintf(stderr, "FAIL: %s, ROTL40 vector %zu\n", impl->name, i + 1);
            return 1;
        }
    }
    printf("  %-9s %d ROTL40 vectors passed (emulated NEON)\n", impl->name,
           KAT_HIAE_ROTL40_COUNT);
    return 0;
}

int
main(void)
{
    return check(&hiae_arm_impl) || check(&hiae_arm_sha3_impl) || check(&hiae_neon_vperm_impl);
}
