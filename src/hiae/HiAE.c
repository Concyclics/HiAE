/*
 * HiAE runtime dispatch.
 *
 * Detects CPU features once and routes the public API to the fastest
 * backend. Adapted from libhiae (MIT, see licenses/libhiae-LICENSE).
 */

#include "HiAE_internal.h"
#include "HiAE_kernels.h"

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
    int has_avx512dq;
    int has_avx512vbmi;
    int has_gfni;
} CPUFeatures;

static CPUFeatures        _cpu_features;
static enum hiae_uarch    _cpu_uarch = HIAE_UARCH_UNKNOWN;
static const HiAE_impl_t *hiae_impl        = NULL;
static const char        *forced_impl_name = NULL;

#define CPUID_EBX_AVX2     0x00000020
#define CPUID_EBX_AVX512F  0x00010000
#define CPUID_EBX_AVX512DQ 0x00020000
#define CPUID_EBX_AVX512BW 0x40000000
#define CPUID_EBX_AVX512VL 0x80000000

#define CPUID_ECX_SSSE3   0x00000200
#define CPUID_ECX_AESNI   0x02000000
#define CPUID_ECX_XSAVE   0x04000000
#define CPUID_ECX_OSXSAVE 0x08000000
#define CPUID_ECX_AVX     0x10000000
#define CPUID_ECX_VAES    0x00000200
#define CPUID_ECX_AVX512VBMI 0x00000002
#define CPUID_ECX_GFNI    0x00000100

#define XCR0_SSE       0x00000002
#define XCR0_AVX       0x00000004
#define XCR0_OPMASK    0x00000020
#define XCR0_ZMM_HI256 0x00000040
#define XCR0_HI16_ZMM  0x00000080

/* hwcap bits, defined here so that old auxv headers do not disable features */
#define HIAE_AARCH64_HWCAP_ASIMD (1L << 1)
#define HIAE_AARCH64_HWCAP_AES   (1L << 3)
#define HIAE_AARCH64_HWCAP_CPUID (1L << 11)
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
    const uint32_t vendor[3] = { cpu_info[1], cpu_info[3], cpu_info[2] };
    _cpuid(cpu_info, 0x00000001);
    {
        /* Display family and model (CPUID leaf 1). A tuning hint only. */
        unsigned int family = (cpu_info[0] >> 8) & 0xfU;
        unsigned int model  = (cpu_info[0] >> 4) & 0xfU;
        if (family == 0xfU) {
            family += (cpu_info[0] >> 20) & 0xffU;
        }
        if (family == 6U || family >= 0xfU) {
            model |= ((cpu_info[0] >> 16) & 0xfU) << 4;
        }
        if (memcmp(vendor, "AuthenticAMD", 12) == 0 || memcmp(vendor, "HygonGenuine", 12) == 0) {
            if (family == 0x19U) {
                _cpu_uarch = ((model >= 0x10U && model <= 0x1fU) ||
                              (model >= 0x60U && model <= 0x7fU) ||
                              (model >= 0xa0U && model <= 0xafU))
                                 ? HIAE_UARCH_ZEN4
                                 : HIAE_UARCH_ZEN3;
            } else if (family == 0x1aU) {
                _cpu_uarch = (model >= 0x10U && model <= 0x1fU) ? HIAE_UARCH_ZEN5C
                                                                 : HIAE_UARCH_ZEN5;
            }
        } else if (memcmp(vendor, "GenuineIntel", 12) == 0 && family == 6U) {
            switch (model) {
            case 0x55U: /* Skylake-SP, Cascade Lake, Cooper Lake */
                _cpu_uarch = HIAE_UARCH_SKX;
                break;
            case 0x6aU: case 0x6cU: case 0x7dU: case 0x7eU: /* Ice Lake */
            case 0x8cU: case 0x8dU:                         /* Tiger Lake */
            case 0xa7U:                                     /* Rocket Lake */
                _cpu_uarch = HIAE_UARCH_ICL;
                break;
            case 0x8fU: case 0xcfU: case 0xadU: case 0xaeU: /* SPR, EMR, GNR */
                _cpu_uarch = HIAE_UARCH_SPR;
                break;
            default:
                break;
            }
        }
    }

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
        cpu_features->has_gfni = ((cpu_info7[2] & CPUID_ECX_GFNI) != 0x0);
#    ifdef HAVE_AVX512FINTRIN_H
        if ((xcr0 & (XCR0_OPMASK | XCR0_ZMM_HI256 | XCR0_HI16_ZMM)) ==
            (XCR0_OPMASK | XCR0_ZMM_HI256 | XCR0_HI16_ZMM)) {
            cpu_features->has_avx512f  = ((cpu_info7[1] & CPUID_EBX_AVX512F) != 0x0);
            cpu_features->has_avx512vl = ((cpu_info7[1] & CPUID_EBX_AVX512VL) != 0x0);
            cpu_features->has_avx512bw = ((cpu_info7[1] & CPUID_EBX_AVX512BW) != 0x0);
            cpu_features->has_avx512dq = ((cpu_info7[1] & CPUID_EBX_AVX512DQ) != 0x0);
            cpu_features->has_avx512vbmi = ((cpu_info7[2] & CPUID_ECX_AVX512VBMI) != 0x0);
        }
#    endif
    }
    return 0;
#endif
}

#if defined(__APPLE__) && defined(CPU_TYPE_ARM64) && defined(CPU_SUBTYPE_ARM64E) && \
    !(defined(HIAE_HAS_HW_AES) && defined(HIAE_HAS_HW_SHA3))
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
#    if defined(__APPLE__)
    {
        uint32_t family      = 0;
        size_t   family_size = sizeof family;
        if (sysctlbyname("hw.cpufamily", &family, &family_size, NULL, 0) == 0) {
            _cpu_uarch = family == 0x6f5129acU ? HIAE_UARCH_APPLE_M4 : HIAE_UARCH_APPLE;
        }
    }
#    elif defined(HAVE_GETAUXVAL) && (defined(__GNUC__) || defined(__clang__))
    /* Linux exposes MIDR_EL1 to userspace with HWCAP_CPUID. On mixed-core
     * systems it describes the detecting core only: a tuning hint. */
    if (getauxval(AT_HWCAP) & HIAE_AARCH64_HWCAP_CPUID) {
        uint64_t midr;
        __asm__ volatile("mrs %0, MIDR_EL1" : "=r"(midr));
        unsigned int part = (unsigned int) ((midr >> 4) & 0xfffU);
        if (((midr >> 24) & 0xffU) == 0x41U) {
            if (part == 0xd05U) {
                _cpu_uarch = HIAE_UARCH_CORTEX_A55;
            } else if (part == 0xd83U || part == 0xd84U) {
                _cpu_uarch = HIAE_UARCH_NEOVERSE_V3;
            }
        }
    }
#    endif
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

/* ------------------------------------------------------------------------- */
/* Assembly kernel sets (src/asm), chosen per microarchitecture              */
/* ------------------------------------------------------------------------- */

const hiae_kernel_t        *hiae_active_kernel  = NULL;
static const hiae_kernel_t *forced_kernel       = NULL;
static int                  forced_kernel_none  = 0;

static const hiae_kernel_t *const *const hiae_kernel_lists[] = {
    hiae_kernels_x86_vaes, hiae_kernels_x86_aesni, hiae_kernels_arm
};
#define HIAE_NUM_KERNEL_LISTS (sizeof hiae_kernel_lists / sizeof hiae_kernel_lists[0])

static unsigned
hiae_feature_mask(void)
{
    if (!_cpu_features.initialized) {
        hiae_runtime_get_cpu_features();
    }
    const CPUFeatures *f = &_cpu_features;
    return (f->has_avx2 ? HIAE_FEAT_AVX2 : 0u) | (f->has_avx512f ? HIAE_FEAT_AVX512F : 0u) |
           (f->has_avx512vl ? HIAE_FEAT_AVX512VL : 0u) |
           (f->has_avx512bw ? HIAE_FEAT_AVX512BW : 0u) |
           (f->has_avx512dq ? HIAE_FEAT_AVX512DQ : 0u) |
           (f->has_avx512vbmi ? HIAE_FEAT_AVX512VBMI : 0u) |
           (f->has_vaes && f->has_avx2 ? HIAE_FEAT_VAES : 0u) |
           (f->has_gfni ? HIAE_FEAT_GFNI : 0u) | (f->has_neon_sha3 ? HIAE_FEAT_NEON_SHA3 : 0u);
}

/* Backend family of a backend table (0: no kernel sets). */
static unsigned
hiae_impl_family(const HiAE_impl_t *impl)
{
    if (impl == &hiae_vaes_avx512_impl) {
        return HIAE_KFAM_VAES;
    }
    if (impl == &hiae_aesni_impl) {
        return HIAE_KFAM_AESNI;
    }
    if (impl == &hiae_arm_sha3_impl) {
        return HIAE_KFAM_ARM_SHA3;
    }
    if (impl == &hiae_arm_impl) {
        return HIAE_KFAM_ARM;
    }
    return 0;
}

/* A runnable "<family>-generic" kernel set serving this backend, or NULL. */
static const hiae_kernel_t *
hiae_generic_kernel(unsigned family, unsigned features)
{
    for (size_t l = 0; l < sizeof hiae_kernel_lists / sizeof hiae_kernel_lists[0]; l++) {
        for (const hiae_kernel_t *const *k = hiae_kernel_lists[l]; *k != NULL; k++) {
            size_t n = strlen((*k)->name);
            if (((*k)->families & family) != 0u && hiae_kernel_runnable(*k, features) && n > 8 &&
                strcmp((*k)->name + n - 8, "-generic") == 0) {
                return *k;
            }
        }
    }
    return NULL;
}

/*
 * Activates the kernel set for the selected backend (or none). The family's
 * pick() decides; as a safety net, a choice the CPU cannot run, or no choice
 * for an unknown microarchitecture, falls back to the family's generic set,
 * so new CPUs keep an assembly kernel of their backend.
 */
static void
hiae_select_kernel(void)
{
    const hiae_kernel_t *k        = NULL;
    unsigned             family   = hiae_impl != NULL ? hiae_impl_family(hiae_impl) : 0u;
    unsigned             features = hiae_feature_mask();

    if (family != 0u && !forced_kernel_none) {
        if (forced_kernel != NULL && (forced_kernel->families & family) != 0u) {
            k = forced_kernel;
        } else {
            if (family == HIAE_KFAM_VAES) {
                k = hiae_pick_x86_vaes(_cpu_uarch, features);
            } else if (family == HIAE_KFAM_AESNI) {
                k = hiae_pick_x86_aesni(_cpu_uarch, features);
            } else {
                k = hiae_pick_arm(_cpu_uarch, features, family);
            }
            if (k != NULL ? ((k->families & family) == 0u || !hiae_kernel_runnable(k, features))
                          : _cpu_uarch == HIAE_UARCH_UNKNOWN) {
                k = hiae_generic_kernel(family, features);
            }
        }
        if (k != NULL && ((k->families & family) == 0u || !hiae_kernel_runnable(k, features))) {
            k = NULL;
        }
    }
    hiae_active_kernel = k;
}

static const hiae_kernel_t *
hiae_find_kernel(const char *name)
{
    for (size_t l = 0; l < HIAE_NUM_KERNEL_LISTS; l++) {
        for (const hiae_kernel_t *const *k = hiae_kernel_lists[l]; *k != NULL; k++) {
            if (strcmp((*k)->name, name) == 0) {
                return *k;
            }
        }
    }
    return NULL;
}

/* Whether some backend the kernel set serves runs on this CPU. */
static int
hiae_kernel_usable(const hiae_kernel_t *k)
{
    if (!hiae_kernel_runnable(k, hiae_feature_mask())) {
        return 0;
    }
    return ((k->families & HIAE_KFAM_VAES) && hiae_impl_supported(&hiae_vaes_avx512_impl)) ||
           ((k->families & HIAE_KFAM_AESNI) && hiae_impl_supported(&hiae_aesni_impl)) ||
           ((k->families & HIAE_KFAM_ARM_SHA3) && hiae_impl_supported(&hiae_arm_sha3_impl)) ||
           ((k->families & HIAE_KFAM_ARM) && hiae_impl_supported(&hiae_arm_impl));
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

static HIAE_NOINLINE void
hiae_init_dispatch_slow(void)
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
    hiae_select_kernel();
}

static inline void
hiae_init_dispatch(void)
{
    if (hiae_impl == NULL) {
        hiae_init_dispatch_slow();
    }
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
        forced_impl_name   = NULL;
        forced_kernel      = NULL;
        forced_kernel_none = 0;
        hiae_impl          = NULL;
        hiae_init_dispatch();
        return 0;
    }
    const HiAE_impl_t *requested = hiae_get_impl_by_name(impl_name);
    if (requested == NULL) {
        return -1; /* unknown, not compiled in, or not supported by this CPU */
    }
    forced_impl_name = requested->name;
    hiae_impl        = requested;
    hiae_select_kernel();
    return 0;
}

int
hiae_kernel_names(const char **names, int max)
{
    int n = 0;
    for (size_t l = 0; l < HIAE_NUM_KERNEL_LISTS; l++) {
        for (const hiae_kernel_t *const *k = hiae_kernel_lists[l]; *k != NULL; k++) {
            if (hiae_kernel_usable(*k)) {
                if (n < max) {
                    names[n] = (*k)->name;
                }
                n++;
            }
        }
    }
    return n;
}

int
hiae_force_kernel(const char *name)
{
    hiae_init_dispatch();
    if (name == NULL || strcmp(name, "intrin") == 0) {
        forced_kernel      = NULL;
        forced_kernel_none = name != NULL;
        hiae_select_kernel();
        return 0;
    }
    const hiae_kernel_t *k = hiae_find_kernel(name);
    if (k == NULL || !hiae_kernel_runnable(k, hiae_feature_mask()) ||
        (k->families & hiae_impl_family(hiae_impl)) == 0u) {
        return -1;
    }
    forced_kernel      = k;
    forced_kernel_none = 0;
    hiae_select_kernel();
    return 0;
}

const char *
hiae_kernel_name(void)
{
    hiae_init_dispatch();
    return hiae_active_kernel != NULL ? hiae_active_kernel->name : "intrin";
}

const char *
hiae_uarch_name(void)
{
    static const char *const names[HIAE_UARCH_COUNT] = {
        "unknown", "zen3",     "zen4",  "zen5",        "zen5c",      "skx",
        "icl",     "spr",      "apple-m4", "apple", "neoverse-v3", "cortex-a55"
    };
    if (!_cpu_features.initialized) {
        hiae_runtime_get_cpu_features();
    }
    return names[_cpu_uarch];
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

/*
 * The public functions call the active assembly kernel set directly (one
 * indirect call); the backend tables handle everything else.
 */
void
HiAE_init(HiAE_state_t *state, const uint8_t *key, const uint8_t *nonce)
{
    hiae_init_dispatch();
    const hiae_kernel_t *k = hiae_active_kernel;
    if (k != NULL) {
        k->init(state->opaque, key, nonce);
        return;
    }
    hiae_impl->init(state, key, nonce);
}

void
HiAE_absorb(HiAE_state_t *state, const uint8_t *ad, size_t len)
{
    hiae_init_dispatch();
    const hiae_kernel_t *k = hiae_active_kernel;
    if (k != NULL) {
        if (len != 0) {
            k->absorb(state->opaque, ad, len);
        }
        return;
    }
    hiae_impl->absorb(state, ad, len);
}

void
HiAE_finalize(HiAE_state_t *state, uint64_t ad_len, uint64_t msg_len, uint8_t *tag)
{
    hiae_init_dispatch();
    const hiae_kernel_t *k = hiae_active_kernel;
    if (k != NULL) {
        k->finalize(state->opaque, ad_len, msg_len, tag);
        return;
    }
    hiae_impl->finalize(state, ad_len, msg_len, tag);
}

int
hiae_verify(HiAE_state_t *state, uint64_t ad_len, uint64_t msg_len, const uint8_t *tag)
{
    hiae_init_dispatch();
    const hiae_kernel_t *k = hiae_active_kernel;
    if (k != NULL) {
        uint8_t computed[HIAE_MACBYTES];
        k->finalize(state->opaque, ad_len, msg_len, computed);
        int ret = hiae_constant_time_compare(computed, tag, HIAE_MACBYTES);
        hiae_memzero(computed, sizeof computed);
        return ret;
    }
    return hiae_impl->verify(state, ad_len, msg_len, tag);
}

void
HiAE_enc(HiAE_state_t *state, uint8_t *ci, const uint8_t *mi, size_t size)
{
    hiae_init_dispatch();
    const hiae_kernel_t *k = hiae_active_kernel;
    if (k != NULL) {
        if (size != 0) {
            k->enc(state->opaque, ci, mi, size);
        }
        return;
    }
    hiae_impl->enc(state, ci, mi, size);
}

void
HiAE_dec(HiAE_state_t *state, uint8_t *mi, const uint8_t *ci, size_t size)
{
    hiae_init_dispatch();
    const hiae_kernel_t *k = hiae_active_kernel;
    if (k != NULL) {
        if (size != 0) {
            k->dec(state->opaque, mi, ci, size);
        }
        return;
    }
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
    const hiae_kernel_t *k = hiae_active_kernel;
    if (k != NULL && k->seal != NULL) {
        k->seal(key, nonce, ad, ad_len, msg, ct, msg_len, tag);
        return 0;
    }
    return hiae_impl->encrypt(key, nonce, msg, ct, msg_len, ad, ad_len, tag);
}

int
HiAE_decrypt(const uint8_t *key, const uint8_t *nonce, uint8_t *msg, const uint8_t *ct,
             size_t ct_len, const uint8_t *ad, size_t ad_len, const uint8_t *tag)
{
    hiae_init_dispatch();
    const hiae_kernel_t *k = hiae_active_kernel;
    if (k != NULL && k->open != NULL) {
        uint8_t computed[HIAE_MACBYTES];
        k->open(key, nonce, ad, ad_len, ct, msg, ct_len, computed);
        int ret = hiae_constant_time_compare(computed, tag, HIAE_MACBYTES);
        hiae_memzero(computed, sizeof computed);
        if (ret != 0 && ct_len) {
            /* Never release unauthenticated plaintext. */
            hiae_memzero(msg, ct_len);
        }
        return ret;
    }
    return hiae_impl->decrypt(key, nonce, msg, ct, ct_len, ad, ad_len, tag);
}

int
HiAE_mac(const uint8_t *key, const uint8_t *nonce, const uint8_t *data, size_t data_len,
         uint8_t *tag)
{
    hiae_init_dispatch();
    const hiae_kernel_t *k = hiae_active_kernel;
    if (k != NULL && k->mac != NULL) {
        k->mac(key, nonce, data, data_len, tag);
        return 0;
    }
    return hiae_impl->mac(key, nonce, data, data_len, tag);
}
