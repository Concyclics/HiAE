/*
 * HiAE runtime dispatch.
 *
 * Detects CPU features once and routes the public API to the fastest
 * backend. Adapted from libhiae (MIT, see licenses/libhiae-LICENSE).
 */

#include "HiAE_internal.h"

#ifdef HAVE_ANDROID_GETCPUFEATURES
#    include <cpu-features.h>
#endif
#ifdef __APPLE__
#    include <mach/machine.h>
#    include <sys/sysctl.h>
#    include <sys/types.h>
#endif
#ifdef HAVE_SYS_AUXV_H
#    include <sys/auxv.h>
#endif
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
#    include <intrin.h>
#endif

#ifndef AT_HWCAP
#    define AT_HWCAP 16
#endif
#ifndef AT_HWCAP2
#    define AT_HWCAP2 26
#endif

typedef struct CPUFeatures {
    int initialized;
    int has_neon;
    int has_neon_aes;
    int has_neon_sha3;
    int has_avx;
    int has_avx2;
    int has_avx512f;
    int has_avx512vl;
    int has_avx512bw;
    int has_aesni;
    int has_ssse3;
    int has_vaes;
} CPUFeatures;

static CPUFeatures        _cpu_features;
static const HiAE_impl_t *hiae_impl        = NULL;
static const char        *forced_impl_name = NULL;

#define CPUID_EBX_AVX2     0x00000020
#define CPUID_EBX_AVX512F  0x00010000
#define CPUID_EBX_AVX512BW 0x40000000
#define CPUID_EBX_AVX512VL 0x80000000

#define CPUID_ECX_SSSE3   0x00000200
#define CPUID_ECX_AESNI   0x02000000
#define CPUID_ECX_XSAVE   0x04000000
#define CPUID_ECX_OSXSAVE 0x08000000
#define CPUID_ECX_AVX     0x10000000
#define CPUID_ECX_VAES    0x00000200

#define XCR0_SSE       0x00000002
#define XCR0_AVX       0x00000004
#define XCR0_OPMASK    0x00000020
#define XCR0_ZMM_HI256 0x00000040
#define XCR0_HI16_ZMM  0x00000080

/* hwcap bits, defined here so that old auxv headers do not disable features */
#define HIAE_AARCH64_HWCAP_ASIMD (1L << 1)
#define HIAE_AARCH64_HWCAP_AES   (1L << 3)
#define HIAE_AARCH64_HWCAP_SHA3  (1L << 17)

#ifdef HAVE_CPUID
static void
_cpuid(unsigned int cpu_info[4U], const unsigned int cpu_info_type)
{
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86)) && !defined(__cpuid)
    __cpuidex((int *) cpu_info, (int) cpu_info_type, 0);
#elif defined(HAVE_CPUID) && defined(__x86_64__)
    cpu_info[0] = cpu_info[1] = cpu_info[2] = cpu_info[3] = 0;
    __asm__ __volatile__("xchgq %%rbx, %q1; cpuid; xchgq %%rbx, %q1"
                         : "=a"(cpu_info[0]), "=&r"(cpu_info[1]), "=c"(cpu_info[2]),
                           "=d"(cpu_info[3])
                         : "0"(cpu_info_type), "2"(0U));
#elif defined(HAVE_CPUID) && defined(__i386__)
    cpu_info[0] = cpu_info[1] = cpu_info[2] = cpu_info[3] = 0;
    __asm__ __volatile__("xchgl %%ebx, %k1; cpuid; xchgl %%ebx, %k1"
                         : "=a"(cpu_info[0]), "=&r"(cpu_info[1]), "=c"(cpu_info[2]),
                           "=d"(cpu_info[3])
                         : "0"(cpu_info_type), "2"(0U));
#else
    (void) cpu_info_type;
    cpu_info[0] = cpu_info[1] = cpu_info[2] = cpu_info[3] = 0;
#endif
}
#endif /* HAVE_CPUID */

static int
_runtime_intel_cpu_features(CPUFeatures *const cpu_features)
{
#ifndef HAVE_CPUID
    (void) cpu_features;
    return -1;
#else
    unsigned int cpu_info[4];
    uint32_t     xcr0 = 0U;

    _cpuid(cpu_info, 0x0);
    if (cpu_info[0] == 0U) {
        return -1;
    }
    const unsigned int max_leaf = cpu_info[0];
    _cpuid(cpu_info, 0x00000001);

    cpu_features->has_ssse3 = ((cpu_info[2] & CPUID_ECX_SSSE3) != 0x0);
#    ifdef HAVE_WMMINTRIN_H
    cpu_features->has_aesni = ((cpu_info[2] & CPUID_ECX_AESNI) != 0x0);
#    endif

#    ifdef HAVE_AVXINTRIN_H
    if ((cpu_info[2] & (CPUID_ECX_AVX | CPUID_ECX_XSAVE | CPUID_ECX_OSXSAVE)) ==
        (CPUID_ECX_AVX | CPUID_ECX_XSAVE | CPUID_ECX_OSXSAVE)) {
#        if defined(_MSC_VER) && defined(_XCR_XFEATURE_ENABLED_MASK) && _MSC_FULL_VER >= 160040219
        xcr0 = (uint32_t) _xgetbv(0);
#        elif defined(HAVE_AVX_ASM)
        __asm__ __volatile__(".byte 0x0f, 0x01, 0xd0" /* XGETBV */
                             : "=a"(xcr0)
                             : "c"((uint32_t) 0U)
                             : "%edx");
#        endif
        if ((xcr0 & (XCR0_SSE | XCR0_AVX)) == (XCR0_SSE | XCR0_AVX)) {
            cpu_features->has_avx = 1;
        }
    }
#    endif

    if (cpu_features->has_avx && max_leaf >= 7) {
        unsigned int cpu_info7[4];

        _cpuid(cpu_info7, 0x00000007);
        cpu_features->has_avx2 = ((cpu_info7[1] & CPUID_EBX_AVX2) != 0x0);
        cpu_features->has_vaes =
            cpu_features->has_aesni && ((cpu_info7[2] & CPUID_ECX_VAES) != 0x0);
#    ifdef HAVE_AVX512FINTRIN_H
        if ((xcr0 & (XCR0_OPMASK | XCR0_ZMM_HI256 | XCR0_HI16_ZMM)) ==
            (XCR0_OPMASK | XCR0_ZMM_HI256 | XCR0_HI16_ZMM)) {
            cpu_features->has_avx512f  = ((cpu_info7[1] & CPUID_EBX_AVX512F) != 0x0);
            cpu_features->has_avx512vl = ((cpu_info7[1] & CPUID_EBX_AVX512VL) != 0x0);
            cpu_features->has_avx512bw = ((cpu_info7[1] & CPUID_EBX_AVX512BW) != 0x0);
        }
#    endif
    }
    return 0;
#endif
}

#if defined(__APPLE__) && defined(CPU_TYPE_ARM64) && defined(CPU_SUBTYPE_ARM64E)
static inline int
_have_feature(const char *feature)
{
    int64_t feature_present = 0;
    size_t  size            = sizeof(feature_present);
    if (sysctlbyname(feature, &feature_present, &size, NULL, 0) != 0) {
        return 0;
    }
    return (int) feature_present;
}
#elif defined(HIAE_ARCH_AARCH64) && defined(HAVE_GETAUXVAL) && \
    !(defined(HIAE_HAS_HW_AES) && defined(HIAE_HAS_HW_SHA3))
static inline int
_have_hwcap(int hwcap_id, unsigned long bit)
{
    return (getauxval((unsigned long) hwcap_id) & bit) != 0;
}
#endif

static int
_runtime_arm_cpu_features(CPUFeatures *const cpu_features)
{
#ifndef HIAE_ARCH_AARCH64
    (void) cpu_features;
    return -1;
#else
    cpu_features->has_neon = 1; /* ASIMD is mandatory on AArch64 */

#    if defined(HIAE_HAS_HW_AES)
    cpu_features->has_neon_aes = 1;
#    elif defined(_M_ARM64)
    cpu_features->has_neon_aes = 1; /* every Windows on Arm CPU has the crypto extensions */
#    elif defined(__APPLE__) && defined(CPU_TYPE_ARM64) && defined(CPU_SUBTYPE_ARM64E)
    cpu_features->has_neon_aes = _have_feature("hw.optional.arm.FEAT_AES");
#    elif defined(HAVE_ANDROID_GETCPUFEATURES) && defined(ANDROID_CPU_ARM_FEATURE_AES)
    cpu_features->has_neon_aes = (android_getCpuFeatures() & ANDROID_CPU_ARM_FEATURE_AES) != 0x0;
#    elif defined(HAVE_GETAUXVAL) && !defined(__APPLE__)
    cpu_features->has_neon_aes = _have_hwcap(AT_HWCAP, HIAE_AARCH64_HWCAP_AES);
#    endif

    /* The SHA3 backend also needs AES. */
    if (cpu_features->has_neon_aes == 0) {
        return 0;
    }
#    if defined(HIAE_HAS_HW_SHA3)
    cpu_features->has_neon_sha3 = 1;
#    elif defined(__APPLE__) && defined(CPU_TYPE_ARM64) && defined(CPU_SUBTYPE_ARM64E)
    cpu_features->has_neon_sha3 = _have_feature("hw.optional.arm.FEAT_SHA3");
#    elif defined(HAVE_GETAUXVAL) && !defined(__APPLE__)
    cpu_features->has_neon_sha3 = _have_hwcap(AT_HWCAP, HIAE_AARCH64_HWCAP_SHA3);
#    endif
    return 0;
#endif
}

static void
hiae_runtime_get_cpu_features(void)
{
    memset(&_cpu_features, 0, sizeof _cpu_features);
    (void) _runtime_arm_cpu_features(&_cpu_features);
    (void) _runtime_intel_cpu_features(&_cpu_features);
    _cpu_features.initialized = 1;
}

/*
 * Backends in order of preference. Stubs (name == NULL) are skipped, so each
 * target only sees the backends built for it:
 *
 *   x86-64   VAES+AVX512 > AES-NI > AES-NI-SSE > SSSE3-VPERM > Software
 *   AArch64  ARM SHA3 > ARM NEON > NEON-VPERM > Software
 *   other    Software
 */
static const HiAE_impl_t *const hiae_impls[] = {
    &hiae_vaes_avx512_impl, &hiae_aesni_impl, &hiae_aesni_sse_impl, &hiae_ssse3_impl,
    &hiae_arm_sha3_impl,    &hiae_arm_impl,   &hiae_neon_vperm_impl,
#ifndef HIAE_HAS_HW_AES
    &hiae_software_impl,
#endif
};
#define HIAE_NUM_IMPLS (sizeof hiae_impls / sizeof hiae_impls[0])

/* Whether the running CPU can execute a compiled-in backend. */
static int
hiae_impl_supported(const HiAE_impl_t *impl)
{
    if (impl->name == NULL) {
        return 0;
    }
    if (!_cpu_features.initialized) {
        hiae_runtime_get_cpu_features();
    }
    const CPUFeatures *f = &_cpu_features;
    if (impl == &hiae_vaes_avx512_impl) {
        return f->has_vaes && f->has_avx512f && f->has_avx512vl && f->has_avx512bw;
    }
    if (impl == &hiae_aesni_impl) {
        return f->has_aesni && f->has_ssse3 && f->has_avx;
    }
    if (impl == &hiae_aesni_sse_impl) {
        return f->has_aesni && f->has_ssse3;
    }
    if (impl == &hiae_ssse3_impl) {
        return f->has_ssse3;
    }
    if (impl == &hiae_arm_sha3_impl) {
        return f->has_neon_aes && f->has_neon_sha3;
    }
    if (impl == &hiae_arm_impl) {
        return f->has_neon_aes;
    }
    if (impl == &hiae_neon_vperm_impl) {
        return f->has_neon;
    }
    return 1; /* Software */
}

static const HiAE_impl_t *
hiae_get_impl_by_name(const char *name)
{
    if (name == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < HIAE_NUM_IMPLS; i++) {
        const HiAE_impl_t *impl = hiae_impls[i];
        if (impl->name != NULL && strcmp(impl->name, name) == 0) {
            return hiae_impl_supported(impl) ? impl : NULL;
        }
    }
    return NULL;
}

static void
hiae_init_dispatch(void)
{
    if (hiae_impl != NULL) {
        return;
    }
    const HiAE_impl_t *impl = NULL;

#ifdef HIAE_FORCED_IMPL
    impl = hiae_get_impl_by_name(HIAE_FORCED_IMPL);
#endif
    if (impl == NULL && forced_impl_name != NULL) {
        impl = hiae_get_impl_by_name(forced_impl_name);
    }
    for (size_t i = 0; impl == NULL && i < HIAE_NUM_IMPLS; i++) {
        if (hiae_impl_supported(hiae_impls[i])) {
            impl = hiae_impls[i];
        }
    }
    /*
     * With a hardware-AES baseline the software backend is not built, so the
     * baseline backend is the last resort even if detection failed.
     */
#if defined(HIAE_HAS_HW_AES) && defined(HIAE_ARCH_X86_64)
    if (impl == NULL) {
        impl = &hiae_aesni_impl;
    }
#elif defined(HIAE_HAS_HW_AES) && defined(HIAE_ARCH_AARCH64)
    if (impl == NULL) {
        impl = &hiae_arm_impl;
    }
#endif
    hiae_impl = impl;
}

int
HiAE_init_library(void)
{
    hiae_init_dispatch();
    return hiae_impl != NULL ? 0 : -1;
}

#if defined(_MSC_VER)
#    pragma section(".CRT$XCU", read)
static void __cdecl _do_HiAE_init_library(void);
__declspec(allocate(".CRT$XCU")) void (*HiAE_init_library_constructor)(void) =
    _do_HiAE_init_library;
#else
static void _do_HiAE_init_library(void) __attribute__((constructor));
#endif

static void
_do_HiAE_init_library(void)
{
    (void) HiAE_init_library();
}

int
HiAE_force_implementation(const char *impl_name)
{
    if (impl_name == NULL) {
        forced_impl_name = NULL;
        hiae_impl        = NULL;
        return 0;
    }
    const HiAE_impl_t *requested = hiae_get_impl_by_name(impl_name);
    if (requested == NULL) {
        return -1; /* unknown, not compiled in, or not supported by this CPU */
    }
    forced_impl_name = requested->name;
    hiae_impl        = requested;
    return 0;
}

const char *
HiAE_get_implementation_name(void)
{
    hiae_init_dispatch();
    return hiae_impl->name;
}

int
HiAE_verify_tag(const uint8_t *expected_tag, const uint8_t *actual_tag)
{
    return hiae_constant_time_compare(expected_tag, actual_tag, HIAE_MACBYTES);
}

void
HiAE_init(HiAE_state_t *state, const uint8_t *key, const uint8_t *nonce)
{
    hiae_init_dispatch();
    hiae_impl->init(state, key, nonce);
}

void
HiAE_absorb(HiAE_state_t *state, const uint8_t *ad, size_t len)
{
    hiae_init_dispatch();
    hiae_impl->absorb(state, ad, len);
}

void
HiAE_finalize(HiAE_state_t *state, uint64_t ad_len, uint64_t msg_len, uint8_t *tag)
{
    hiae_init_dispatch();
    hiae_impl->finalize(state, ad_len, msg_len, tag);
}

int
hiae_verify(HiAE_state_t *state, uint64_t ad_len, uint64_t msg_len, const uint8_t *tag)
{
    hiae_init_dispatch();
    return hiae_impl->verify(state, ad_len, msg_len, tag);
}

void
HiAE_enc(HiAE_state_t *state, uint8_t *ci, const uint8_t *mi, size_t size)
{
    hiae_init_dispatch();
    hiae_impl->enc(state, ci, mi, size);
}

void
HiAE_dec(HiAE_state_t *state, uint8_t *mi, const uint8_t *ci, size_t size)
{
    hiae_init_dispatch();
    hiae_impl->dec(state, mi, ci, size);
}

void
HiAE_enc_partial_noupdate(HiAE_state_t *state, uint8_t *ci, const uint8_t *mi, size_t size)
{
    assert(size < BLOCK_SIZE);
    hiae_init_dispatch();
    hiae_impl->enc_partial_noupdate(state, ci, mi, size);
}

void
HiAE_dec_partial_noupdate(HiAE_state_t *state, uint8_t *mi, const uint8_t *ci, size_t size)
{
    assert(size < BLOCK_SIZE);
    hiae_init_dispatch();
    hiae_impl->dec_partial_noupdate(state, mi, ci, size);
}

int
HiAE_encrypt(const uint8_t *key, const uint8_t *nonce, const uint8_t *msg, uint8_t *ct,
             size_t msg_len, const uint8_t *ad, size_t ad_len, uint8_t *tag)
{
    hiae_init_dispatch();
    return hiae_impl->encrypt(key, nonce, msg, ct, msg_len, ad, ad_len, tag);
}

int
HiAE_decrypt(const uint8_t *key, const uint8_t *nonce, uint8_t *msg, const uint8_t *ct,
             size_t ct_len, const uint8_t *ad, size_t ad_len, const uint8_t *tag)
{
    hiae_init_dispatch();
    return hiae_impl->decrypt(key, nonce, msg, ct, ct_len, ad, ad_len, tag);
}

int
HiAE_mac(const uint8_t *key, const uint8_t *nonce, const uint8_t *data, size_t data_len,
         uint8_t *tag)
{
    hiae_init_dispatch();
    return hiae_impl->mac(key, nonce, data, data_len, tag);
}
