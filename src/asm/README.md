# HiAE assembly kernels

Standalone assembly for the hardware-AES backends, one *kernel set* per
backend family and microarchitecture. No assembly is embedded in the C
sources. The intrinsic backends (`src/hiae/*.c`) remain the reference and the
fallback ("intrin"): they run when no kernel set applies, with `-DHIAE_NO_ASM`,
on Windows, and on CPUs without the required instructions.

| Directory | Backend family | Files |
|---|---|---|
| `x86_64/` | `VAES+AVX512` | `hiae_vaes_<cpu>.S` |
| `x86_64/` | `AES-NI` | `hiae_aesni_<cpu>.S` |
| `aarch64/` | `ARM SHA3`, `ARM NEON` | `hiae_arm_<cpu>.S` |

A set is named `<family>-<cpu>`, where `<cpu>` is the GCC `-march` (x86-64) or `-mcpu` (AArch64)
value of the core it is tuned for, with GCC's `+feature` suffix where the set needs an optional
extension, and `generic` for the set that serves unknown cores (as in `-mtune=generic`):

| Set | GCC option | Cores |
|---|---|---|
| `vaes-znver4` | `-march=znver4` | Zen 4 |
| `vaes-znver5` | `-march=znver5` | Zen 5, Zen 5c |
| `vaes-icelake-server` | `-march=icelake-server` | Ice Lake, Tiger Lake, Rocket Lake |
| `vaes-sapphirerapids` | `-march=sapphirerapids` | Sapphire, Emerald, Granite Rapids |
| `vaes-generic` | `-mtune=generic` | other VAES + AVX-512 cores |
| `aesni-skylake-avx512` | `-march=skylake-avx512` | Skylake-SP, Cascade Lake, Cooper Lake |
| `aesni-znver3` | `-march=znver3` | Zen 3 |
| `aesni-generic` | `-mtune=generic` | other AES-NI + AVX cores (Sandy Bridge, Haswell, ...) |
| `arm-apple-m4` | `-mcpu=apple-m4` | Apple M1-M4 |
| `arm-neoverse-v3` | `-mcpu=neoverse-v3` | Neoverse V3 / V3AE |
| `arm-cortex-a55` | `-mcpu=cortex-a55` | Cortex-A55 |
| `arm-generic+sha3` | `-mcpu=generic+sha3` | other AArch64 cores with AES and SHA3 |
| `arm-generic` | `-mcpu=generic` | other AArch64 cores with AES |

File names replace `-` and `+` with `_` (`arm-generic+sha3` is `hiae_arm_generic_sha3.S`), and so
do the entry points (`hiae_k_arm_generic_sha3_enc`). The names are those of the tuning target only:
every set runs on any CPU that has its backend's instructions, whatever the compiler flags.

Generated files come from `tools/asmgen/gen_*.py`; edit the generator, then
regenerate. `make check-asm` regenerates every file into `bin/asmcheck` and
compares. Hand-written files are allowed and are not checked.

## Selection

`src/hiae/HiAE.c` detects the CPU features and the microarchitecture
(`enum hiae_uarch`), picks the backend as before, and then asks the family's
registry (`src/hiae/kernels_x86_vaes.c`, `kernels_x86_aesni.c`,
`kernels_arm.c`) for a kernel set. A set declares the backends it may serve
(`families`) and any extra instruction-set requirements (`features`, e.g.
AVX-512VL registers for an AES-NI set on Cascade Lake, AVX-512 VBMI, EOR3).
A set that is only good on some cores of a family gets its own file and its
own case in the family's `pick` function.

Every family provides a `<family>-generic` set (`vaes-generic`,
`aesni-generic`, ...) that needs only the backend's guaranteed instructions and
uses a schedule that is robust across vendors. `pick` returns it for unknown
or future cores, so a new CPU keeps an assembly kernel of the best backend it
supports instead of dropping to the intrinsics or to an older backend. As a
safety net the dispatcher also falls back to the generic set when `pick`
returns a set the CPU cannot run, or returns nothing for an unknown core.

Tests run every runnable set of every available backend plus "intrin"
(`backend/kernel` labels). `bin/hiae_bench --list` shows them;
`--kernel NAME` / `--kernel intrin` forces one (internal hook
`hiae_force_kernel`, also used by `perf_test --kernel`).

## ABI of a kernel set `<id>`

All functions use the platform C calling convention (System V x86-64,
AAPCS64) and are declared with `HIAE_KERNEL_DECLARE(id)` /
`HIAE_KERNEL_DECLARE_FUSED(id)` in `src/hiae/HiAE_kernels.h`.

```c
void hiae_k_<id>_init(uint8_t *state, const uint8_t *key, const uint8_t *nonce);
void hiae_k_<id>_absorb(uint8_t *state, const uint8_t *src, size_t len);
void hiae_k_<id>_enc(uint8_t *state, uint8_t *dst, const uint8_t *src, size_t len);
void hiae_k_<id>_dec(uint8_t *state, uint8_t *dst, const uint8_t *src, size_t len);
void hiae_k_<id>_finalize(uint8_t *state, uint64_t ad_len, uint64_t msg_len, uint8_t *tag);
/* optional, fused one-shot (NULL in the table: composed from the above) */
void hiae_k_<id>_seal(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t ad_len,
                      const uint8_t *src, uint8_t *dst, size_t len, uint8_t *tag);
void hiae_k_<id>_open(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t ad_len,
                      const uint8_t *src, uint8_t *dst, size_t len, uint8_t *tag_out);
void hiae_k_<id>_mac(const uint8_t *key, const uint8_t *nonce, const uint8_t *data, size_t len,
                     uint8_t *tag);
```

- **State.** 256 bytes: the sixteen 16-byte words S[0..15] in logical order
  (word i at offset 16·i), exactly as the intrinsic backends store it. Any
  alignment. On return from `init`, `absorb`, `enc` and `dec` the state must
  be in this canonical form (all injections applied, no rotation pending).
  After `finalize` its content is unspecified.
- **Lengths.** `absorb`, `enc` and `dec` accept any `len` (0 is a no-op). If
  `len % 16 != 0` the last block is partial: it is zero-padded, the phase is
  closed (the caller makes no further call in that phase), and only `len`
  bytes are read and written. Kernels must never access memory outside
  `[src, src+len)` and `[dst, dst+len)`, including at page boundaries.
  Decryption clears the unused bytes of the recovered final block before
  absorbing it.
- **Aliasing.** `dst == src` (in place) must work; other overlaps are not
  supported. `tag` does not overlap the other buffers.
- **open** writes the *computed* tag; the C wrapper compares it in constant
  time and clears the plaintext on mismatch. No secret-dependent branches or
  memory addresses anywhere; branches on public lengths are fine.
- **finalize** absorbs the length block (bit lengths, little-endian 64-bit
  each) 32 times and writes the XOR of the sixteen words.
- **Registers.** x86-64: keep rbx, rbp, r12–r15 and rsp; all vector registers
  are caller-saved; execute `vzeroupper` before returning if any ymm/zmm
  upper half was written. The 128-byte red zone may be used. AArch64: keep
  x19–x29 and the low 64 bits of v8–v15 (save d8–d15 if used); do not use
  x18 (reserved on Apple).

## Structure inside a set

The operations the library composes:

| Operation | Contents |
|---|---|
| initialization | load key/nonce/constants, 32 updates alternating K0/K1 |
| bulk loops | 16 blocks (one full state rotation, 256 bytes) per iteration for absorb (MAC/AD), encryption and decryption; state stays in registers across iterations |
| tails | 8-, 4-, 2- and 1-block operators composed by the binary decomposition of the remaining full blocks, then the partial block (1–15 bytes, exact-length loads/stores); the register naming follows the accumulated rotation, and the state is stored back in canonical order once |
| finalization | 32 updates with the length block and the 16-word XOR |
| fused one-shot | initialization, AD, message and finalization without storing the state in between |

A file starts with `#include "../hiae_asm.h"`, wraps its body in
`#if HIAE_ASM_X86_64` (or `HIAE_ASM_AARCH64`) … `#endif`, and ends with
`HIAE_ASM_FILE_END`. Declare functions with the `hiae_func` / `hiae_endfunc`
assembler macros. Do not separate statements with `;` (a comment in Apple's
AArch64 assembler).
