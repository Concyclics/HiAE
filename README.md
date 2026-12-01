## HiAE: A High-Throughput Authenticated Encryption Algorithm for Cross-Platform Efficiency

Official implementation of paper "[HiAE: A High-Throughput Authenticated Encryption Algorithm for Cross-Platform Efficiency](https://eprint.iacr.org/2025/377)"

The current C implementation uses the **2026-11-30 ROTL40 revision**. The design note specifies the output tap, initialization, padding, tag and ciphertext compatibility. [ROTL40 design](docs/rotl40.md) · [Public C API](include/HiAE.h)

The library follows the structure of [libhiae](https://github.com/hiae-aead/libhiae): one public header, one source file per backend, and runtime CPU dispatch.

## News

* [2025/07/09] A response to recent  Cryptanalysis on HiAE: [HiAE Remains Secure in Its Intended Model: A Clarification of Claimed Attacks](https://eprint.iacr.org/2025/1235.pdf)

## Design Rational

HiAE is an AES-based authenticated cipher for x86-64 and ARM64. The ROTL40 output combines one AES round, the plaintext block and a 40-bit rotation of state word 9.

#### XAXX Structure

![XAXX.drawio](image/README/XAXX.drawio.png)

## Code layout

```text
include/HiAE.h               public API
src/hiae/HiAE.c              CPU feature detection and runtime dispatch
src/hiae/HiAE_stream.c       streaming API (any chunk size), on top of the low-level API
src/hiae/HiAE_vaes_avx512.c  x86-64 VAES + AVX-512 VL/BW: scheduled inline-asm bulk loops
src/hiae/HiAE_aesni.c        x86-64 AES-NI + AVX              } shared body in HiAE_aesni_body.h
src/hiae/HiAE_aesni_sse.c    x86-64 AES-NI without AVX        }
src/hiae/HiAE_ssse3.c        x86-64 without AES: SSSE3 vector-permute AES  } HiAE_vperm.h,
src/hiae/HiAE_neon_vperm.c   AArch64 without AES: NEON vector-permute AES  } HiAE_soft_body.h
src/hiae/HiAE_arm_sha3.c     AArch64 AES + SHA3 (EOR3)        } shared body in HiAE_neon.h
src/hiae/HiAE_arm.c          AArch64 AES                      }
src/hiae/HiAE_software.c     portable table-based AES (softaes.h), any CPU
src/hiae/HiAE_impl_template.h  per-backend API wrappers and function table
src/hiae/asm/                generated asm (tools/gen_tsr_asm.py, tools/gen_aesni_dec_asm.py)
src/common/                  compiler and CPU capability macros
test/                        known-answer, streaming, functional and performance tests
bench/                       comparison with AEGIS, Rocca-S, AES-GCM and SNOW-V
app/                         HiAE-MAC and HiAE-File-AEAD
```

Each backend file sets its own target with `#pragma GCC target` / `#pragma clang attribute`, so a default build is portable and still contains every backend for the architecture. At load time the library picks the first one the CPU supports:

| | with VAES | with AES | without AES |
|---|---|---|---|
| x86-64 | VAES+AVX512 | AES-NI (AVX), AES-NI-SSE | SSSE3-VPERM |
| AArch64 | | ARM SHA3, ARM NEON | NEON-VPERM |

`Software` is the fallback for every other CPU. The VPERM backends are constant-time; the table-based `Software` backend is not. All backends produce identical output. [Backend details, baseline numbers and optimization notes](docs/backends.md)

## Build and test

```sh
make                 # bin/libhiae.a, tests, perf_test, apps
make test            # every test on every backend this CPU supports
make test-ref        # regenerate the vectors with the Python reference
make neon-emu        # ARM backends on x86-64 (emulated NEON, logic only)
make check-asm       # generated asm matches its generator
```

Or with CMake (installs `hiae::hiae` for `find_package(hiae)`):

```sh
cmake -S . -B build && cmake --build build --parallel
ctest --test-dir build -LE performance --output-on-failure
```

Options: `NATIVE=1` (CMake `-DHIAE_NATIVE=ON`) adds `-march=native` (and drops the fallback backends that baseline makes unnecessary); `HIAE_IMPL=vaes|aesni|aesni-sse|ssse3|arm-sha3|arm|neon-vperm|software` (CMake `-DHIAE_FORCE_IMPL=...`) fixes the backend at compile time. GCC or Clang is required for the x86 backends; MSVC builds get the software backend.

## API

```c
#include "HiAE.h"

uint8_t key[HIAE_KEYBYTES], nonce[HIAE_NONCEBYTES], tag[HIAE_MACBYTES];

HiAE_encrypt(key, nonce, msg, ct, msg_len, ad, ad_len, tag);
if (HiAE_decrypt(key, nonce, msg, ct, msg_len, ad, ad_len, tag) != 0) {
    /* forged or corrupted: msg has been zeroed */
}
HiAE_mac(key, nonce, data, data_len, tag);

/* streaming, any chunk sizes */
HiAE_stream_state_t s;
HiAE_stream_init(&s, key, nonce);
HiAE_stream_absorb(&s, ad, ad_len);
HiAE_stream_encrypt(&s, ct, msg, msg_len);
HiAE_stream_finalize(&s, tag);          /* HiAE_stream_verify() when decrypting */

printf("%s\n", HiAE_get_implementation_name());
HiAE_force_implementation("AES-NI");    /* -1 if unavailable on this CPU */
```

The low-level `HiAE_init` / `HiAE_absorb` / `HiAE_enc` / `HiAE_dec` / `HiAE_finalize` functions require every call except the last of a phase to be a multiple of 16 bytes. The API matches libhiae; the wire format does not (ROTL40, see the design note).

## Benchmark

```sh
make benchmark                       # fastest backend for this CPU
make benchmark HIAE_IMPL=AES-NI      # a specific backend
```

The benchmark measures encryption only, authenticated seal and authenticated open. It includes AEGIS-128L, AEGIS-256, Rocca-S, AES-256-CTR/GCM and optional SNOW-V/SNOW-V-GCM. [Benchmark setup and CSV formats](bench/README.md)

The published throughput chart and data in `Speed/` cover the 2025 implementation. [Historical benchmark](https://concyclics.github.io/HiAE/Speed/speed.html)

## Applications

#### HiAE-HMAC

The File verification with HiAE MAC mode.

**compile**

```bash
make HiAE-MAC
```

**Usage**

```bash
./bin/HiAE-MAC <input_file> <key> <iv> [buffer_size (MB)]
```

**Example**

```bash
./bin/HiAE-MAC README.md 1926 0817
```

#### File AEAD Encryption & Decryption

The File encryption will auto append the AEAD tag after the file for integrity protection.

**compile**

```bash
make HiAE-File-AEAD
```

**Usage**

```bash
./bin/HiAE-File-AEAD <encrypt/decrypt> <input_file> <output_file> <key> <iv> [buffer_size (MB)]
```

**Example**

```bash
./bin/HiAE-File-AEAD encrypt message.bin message.enc 1926 0817
./bin/HiAE-File-AEAD decrypt message.enc recovered.bin 1926 0817
```

## Third-party code

The dispatcher, streaming API, software AES and ARM backends are adapted from [libhiae](https://github.com/hiae-aead/libhiae) (MIT, [license](licenses/libhiae-LICENSE)).

## Acknowledgements

I would like to extend my heartfelt thanks to the following individuals for their assistance in testing the performance data:

- [XIE Wenzheng @ SCUT](https://github.com/albertxwz)
- [ZHANG Tianle @ SCUT](mailto:terryjoy0111@gmail.com)
- [ZHU Di @ SYSU](mailto:zhud29@mail3.sysu.edu.cn)
- [YE Fengwei @ SYSU](https://github.com/ATYXXA)
- [ZHENG Haowen @ NCKU](https://github.com/IslandCreatureCTU)
- [FU Ze @ BIT](https://github.com/Endericedragon)
- [SU Changran @ NJU](mailto:2113848254@qq.com)

Their contributions were crucial in ensuring the scalability of HiAE across various platforms.

## Cite This Work

```
@misc{HiAE,
      author = {Han Chen and Tao Huang and Phuong Pham and Shuang Wu},
      title = {HiAE: A High-Throughput Authenticated Encryption Algorithm for Cross-Platform Efficiency},
      howpublished = {Cryptology {ePrint} Archive, Paper 2025/377},
      year = {2025},
      url = {https://eprint.iacr.org/2025/377}
}
```
