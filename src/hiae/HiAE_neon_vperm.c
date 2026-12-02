/*
 * HiAE NEON-VPERM backend: AArch64 without the AES extension (for example the
 * Cortex-A72 of the Raspberry Pi 4), with the constant-time vector-permute AES
 * round of HiAE_vperm.h on TBL. NEON (ASIMD) is mandatory on AArch64.
 *
 * Built when the compilation baseline does not guarantee the AES extension
 * (see cpu.h). Baseline implementation, not yet tuned on hardware.
 */
#include "HiAE_internal.h"

#if (defined(HIAE_ARCH_AARCH64) && !defined(HIAE_HAS_HW_AES)) || defined(HIAE_NEON_EMULATION)

#    include <arm_neon.h>

typedef uint8x16_t DATA128b;
#    define SIMD_LOAD(x)       vld1q_u8(x)
#    define SIMD_STORE(dst, x) vst1q_u8(dst, x)
#    define SIMD_XOR(a, b)     veorq_u8(a, b)
#    define SIMD_AND(a, b)     vandq_u8(a, b)
#    define SIMD_ZERO_128()    vmovq_n_u8(0)

#    define VP_T            uint8x16_t
#    define VP_LOAD(p)      vld1q_u8(p)
#    define VP_SHUF(t, idx) vqtbl1q_u8((t), (idx))
#    define VP_XOR(a, b)    veorq_u8(a, b)
#    define VP_AND(a, b)    vandq_u8(a, b)
#    define VP_SHR4(x)      vshrq_n_u8((x), 4)
#    include "HiAE_vperm.h"

static const uint8_t TAP_IDX[16] = { HIAE_TAP_IDX_BYTES };
#    define TAP(x) vqtbl1q_u8((x), vld1q_u8(TAP_IDX))

#    include "HiAE_soft_body.h"

#    define HIAE_IMPL_NAME   "NEON-VPERM"
#    define HIAE_IMPL_SYMBOL hiae_neon_vperm_impl
#    include "HiAE_impl_template.h"

#else
HIAE_IMPL_STUB(hiae_neon_vperm_impl);
#endif
