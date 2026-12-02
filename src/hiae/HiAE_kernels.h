/*
 * Standalone assembly kernels and their per-microarchitecture selection.
 *
 * A kernel set is a group of functions in src/asm/<arch>/ that implement
 * the whole HiAE data path for one backend family on one microarchitecture
 * (initialization, AD absorption / MAC, encryption, decryption, finalization,
 * optionally fused one-shot AEAD and MAC). The ABI is documented in
 * src/asm/README.md. Each family registers its kernel sets in
 * src/hiae/kernels_<family>.c and chooses one per microarchitecture; the
 * dispatcher (HiAE.c) activates the choice for the selected backend. The
 * backend's intrinsic implementation remains the fallback ("intrin").
 */
#ifndef HIAE_KERNELS_H
#define HIAE_KERNELS_H

#include "HiAE_internal.h"

#if (defined(__ELF__) || defined(__APPLE__)) && (defined(__GNUC__) || defined(__clang__))
#    define HIAE_HIDDEN __attribute__((visibility("hidden")))
#else
#    define HIAE_HIDDEN
#endif

/* Microarchitecture of the CPU that ran the detection (a tuning hint only;
 * instruction availability is always checked separately). */
enum hiae_uarch {
    HIAE_UARCH_UNKNOWN = 0,
    /* x86-64 */
    HIAE_UARCH_ZEN3,  /* family 19h, other models (Milan, Vermeer, Chagall, ...) */
    HIAE_UARCH_ZEN4,  /* family 19h, models 10-1F, 60-7F, A0-AF */
    HIAE_UARCH_ZEN5,  /* family 1Ah (Turin, Granite Ridge, ...) */
    HIAE_UARCH_ZEN5C, /* family 1Ah, models 10-1F (Turin dense) */
    HIAE_UARCH_SKX,   /* Skylake-SP / Cascade Lake / Cooper Lake: AVX-512, no VAES */
    HIAE_UARCH_ICL,   /* Ice Lake / Tiger Lake / Rocket Lake */
    HIAE_UARCH_SPR,   /* Sapphire Rapids / Emerald Rapids / Granite Rapids */
    /* AArch64 */
    HIAE_UARCH_APPLE_M4,
    HIAE_UARCH_APPLE,       /* other Apple cores */
    HIAE_UARCH_NEOVERSE_V3, /* Neoverse V3 / V3AE */
    HIAE_UARCH_CORTEX_A55,
    HIAE_UARCH_COUNT
};

/* Optional instruction-set requirements of a kernel set beyond its backend. */
#define HIAE_FEAT_AVX2        (1u << 0)
#define HIAE_FEAT_AVX512F     (1u << 1)
#define HIAE_FEAT_AVX512VL    (1u << 2)
#define HIAE_FEAT_AVX512BW    (1u << 3)
#define HIAE_FEAT_AVX512DQ    (1u << 4)
#define HIAE_FEAT_AVX512VBMI  (1u << 5)
#define HIAE_FEAT_VAES        (1u << 6) /* VAES with VEX ymm (e.g. Zen 3) */
#define HIAE_FEAT_GFNI        (1u << 7)
#define HIAE_FEAT_NEON_SHA3   (1u << 8)

/* Backends a kernel set may serve (bit mask). */
#define HIAE_KFAM_VAES     (1u << 0) /* "VAES+AVX512" */
#define HIAE_KFAM_AESNI    (1u << 1) /* "AES-NI" */
#define HIAE_KFAM_ARM_SHA3 (1u << 2) /* "ARM SHA3" */
#define HIAE_KFAM_ARM      (1u << 3) /* "ARM NEON" */

/*
 * Kernel entry points. The state is the 256-byte public state (sixteen words
 * in logical order, any alignment). See src/asm/README.md for the contract.
 */
typedef void (*hiae_k_init_fn)(uint8_t *state, const uint8_t *key, const uint8_t *nonce);
typedef void (*hiae_k_absorb_fn)(uint8_t *state, const uint8_t *src, size_t len);
typedef void (*hiae_k_crypt_fn)(uint8_t *state, uint8_t *dst, const uint8_t *src, size_t len);
typedef void (*hiae_k_finalize_fn)(uint8_t *state, uint64_t ad_len, uint64_t msg_len,
                                   uint8_t *tag);
typedef void (*hiae_k_aead_fn)(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad,
                               size_t ad_len, const uint8_t *src, uint8_t *dst, size_t len,
                               uint8_t *tag);
typedef void (*hiae_k_mac_fn)(const uint8_t *key, const uint8_t *nonce, const uint8_t *data,
                              size_t len, uint8_t *tag);

typedef struct hiae_kernel {
    const char        *name;     /* unique, e.g. "vaes-znver4" */
    unsigned           families; /* HIAE_KFAM_* */
    unsigned           features; /* HIAE_FEAT_* required in addition to the backend's */
    hiae_k_init_fn     init;
    hiae_k_absorb_fn   absorb;
    hiae_k_crypt_fn    enc;
    hiae_k_crypt_fn    dec;
    hiae_k_finalize_fn finalize;
    hiae_k_aead_fn     seal; /* optional: one-shot encrypt, writes the tag */
    hiae_k_aead_fn     open; /* optional: one-shot decrypt, writes the computed tag */
    hiae_k_mac_fn      mac;  /* optional: one-shot MAC */
} hiae_kernel_t;

/* Declares the entry points hiae_k_<id>_* of a kernel set. */
#define HIAE_KERNEL_DECLARE(id)                                                               \
    HIAE_HIDDEN void hiae_k_##id##_init(uint8_t *, const uint8_t *, const uint8_t *);         \
    HIAE_HIDDEN void hiae_k_##id##_absorb(uint8_t *, const uint8_t *, size_t);                \
    HIAE_HIDDEN void hiae_k_##id##_enc(uint8_t *, uint8_t *, const uint8_t *, size_t);        \
    HIAE_HIDDEN void hiae_k_##id##_dec(uint8_t *, uint8_t *, const uint8_t *, size_t);        \
    HIAE_HIDDEN void hiae_k_##id##_finalize(uint8_t *, uint64_t, uint64_t, uint8_t *)
#define HIAE_KERNEL_DECLARE_FUSED(id)                                                         \
    HIAE_HIDDEN void hiae_k_##id##_seal(const uint8_t *, const uint8_t *, const uint8_t *,    \
                                        size_t, const uint8_t *, uint8_t *, size_t,           \
                                        uint8_t *);                                           \
    HIAE_HIDDEN void hiae_k_##id##_open(const uint8_t *, const uint8_t *, const uint8_t *,    \
                                        size_t, const uint8_t *, uint8_t *, size_t,           \
                                        uint8_t *);                                           \
    HIAE_HIDDEN void hiae_k_##id##_mac(const uint8_t *, const uint8_t *, const uint8_t *,     \
                                       size_t, uint8_t *)
/* Table initializers for the two declaration groups. */
#define HIAE_KERNEL_FNS(id)                                                                   \
    .init = hiae_k_##id##_init, .absorb = hiae_k_##id##_absorb, .enc = hiae_k_##id##_enc,     \
    .dec = hiae_k_##id##_dec, .finalize = hiae_k_##id##_finalize
#define HIAE_KERNEL_FUSED_FNS(id)                                                             \
    .seal = hiae_k_##id##_seal, .open = hiae_k_##id##_open, .mac = hiae_k_##id##_mac

/*
 * Per-family registries (kernels_<family>.c). Each list is NULL-terminated
 * and may be empty. pick() returns the preferred kernel set for a
 * microarchitecture whose features are all present, or NULL for the
 * backend's intrinsics.
 */
typedef const hiae_kernel_t *(*hiae_kernel_pick_fn)(enum hiae_uarch uarch, unsigned features);
HIAE_HIDDEN extern const hiae_kernel_t *const hiae_kernels_x86_vaes[];
HIAE_HIDDEN extern const hiae_kernel_t *const hiae_kernels_x86_aesni[];
HIAE_HIDDEN extern const hiae_kernel_t *const hiae_kernels_arm[];
HIAE_HIDDEN const hiae_kernel_t *hiae_pick_x86_vaes(enum hiae_uarch uarch, unsigned features);
HIAE_HIDDEN const hiae_kernel_t *hiae_pick_x86_aesni(enum hiae_uarch uarch, unsigned features);
HIAE_HIDDEN const hiae_kernel_t *hiae_pick_arm(enum hiae_uarch uarch, unsigned features,
                                               unsigned family);

/* Whether every feature a kernel set needs is present. */
static inline int
hiae_kernel_runnable(const hiae_kernel_t *k, unsigned features)
{
    return k != NULL && (k->features & ~features) == 0;
}

/* Kernel set of the active backend, or NULL (set by the dispatcher). */
HIAE_HIDDEN extern const hiae_kernel_t *hiae_active_kernel;

/*
 * Internal hooks, exported for the test and benchmark programs only.
 *   hiae_kernel_names: kernel sets runnable on this CPU (any backend family).
 *   hiae_force_kernel: NULL restores automatic selection, "intrin" uses the
 *     backend's intrinsics, otherwise a kernel set of the active backend.
 *     Returns 0 on success, -1 if the set is unknown, not runnable or belongs
 *     to another backend.
 *   hiae_kernel_name: the active kernel set, or "intrin".
 *   hiae_uarch_name: the detected microarchitecture.
 */
int         hiae_kernel_names(const char **names, int max);
int         hiae_force_kernel(const char *name);
const char *hiae_kernel_name(void);
const char *hiae_uarch_name(void);

#endif /* HIAE_KERNELS_H */
