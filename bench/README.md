# HiAE performance benchmark

The harness compiles the HiAE library sources (`../src`, public API in `../include/HiAE.h`), including the per-microarchitecture assembly kernels in `../src/asm`. The library selects its backend and kernel set at runtime; `--impl NAME` (or `make ... HIAE_IMPL=NAME`) forces one of the backends in [docs/backends.md](../docs/backends.md) (the fallback backends exist only in builds whose `MARCH` lacks AES-NI + AVX, e.g. `MARCH=x86-64`), `--kernel NAME|intrin` (or `HIAE_KERNEL=...`) forces a kernel set of that backend, and the CSV `CodePath` column records what ran (for example `VAES+AVX512/vaes-znver5`). It exercises each enabled algorithm with known-answer tests, invalid-tag checks and 1,501 AEAD round trips before timing.

| Implementation | Encryption only | Decryption only | AEAD seal and open | Tag bytes |
|---|---|---|---|---:|
| HiAE ROTL40 | `HiAE_init` + `HiAE_enc` | `HiAE_init` + `HiAE_dec` | `HiAE_encrypt` / `HiAE_decrypt` | 16 |
| libaegis AEGIS-128L | stream_xor | stream_xor | Detached AEGIS-128L | 16 |
| libaegis AEGIS-256 | stream_xor | stream_xor | Detached AEGIS-256 | 16 |
| Rocca (ToSC 2021, `baselines/rocca`) | Initialization and encryption | Initialization and decryption | Rocca | 16 |
| Rocca-S reference | Initialization and encryption | Initialization and decryption | Rocca-S | 32 |
| OpenSSL EVP | AES-256-CTR | AES-256-CTR | AES-256-GCM | 16 |
| Intel IPSec MB 1.5 (x86-64), or the built-in SIMD reference (`baselines/snowv`) | SNOW-V | SNOW-V | SNOW-V-GCM | 16 |

The stream ciphers decrypt with the same keystream XOR as they encrypt; HiAE, Rocca and Rocca-S absorb the recovered plaintext, so their decryption has its own cost.

SNOW-V and SNOW-V-GCM come from Intel IPSec MB 1.5 when it is installed on x86-64 (`SNOWV=1`). Elsewhere, in particular on ARM64, `baselines/snowv/snowv_ref.c` (`SNOWV=ref`) implements them from the ToSC 2019 specification with SIMD: the two LFSRs advance eight cells per step, the FSM uses AES rounds (AES-NI or AESE/AESMC), and GHASH uses PCLMULQDQ or PMULL with four-block aggregation. It reproduces the paper's SNOW-V vector, the IPSec MB SNOW-V-GCM vectors and the IPSec MB round-trip hash of the self test. `run_all.sh` picks IPSec MB when it links and the built-in code otherwise; the CSV `CodePath` column names the one that ran.

Rocca is the original design (256-bit key, 128-bit nonce and tag, eight state words, 20 initialization and finalization rounds). `baselines/rocca` implements it from the paper's Appendix C reference code with the same code shape as the Rocca-S reference (AES-NI on x86-64, NEON AES on ARM64) and reproduces the paper's Appendix D test vectors; see [baselines/rocca/README.md](baselines/rocca/README.md).

## One command: every algorithm, four modes

```sh
bench/run_all.sh             # paper run: 10 lengths, 5 rounds x 50 ms, pinned to the least busy core
bench/run_all.sh --quick     # smoke test (4 lengths, 3 rounds x 20 ms)
make bench-all               # the same as bench/run_all.sh (BENCH_ALL_ARGS=... passes options)
```

The script builds the benchmark (with SNOW-V when Intel IPSec MB compiles and links), runs the self tests, picks the least busy physical core on Linux (`--cpu N` or `--no-pin` override; macOS lets the OS choose), and times HiAE and every baseline (AEGIS-128L, AEGIS-256, Rocca, Rocca-S, AES-256-GCM/CTR, SNOW-V-GCM/SNOW-V) in encryption only, decryption only, AEAD encryption (seal) and AEAD decryption (open) at 64 B to 64 KiB. Results go to `bench/results/<host>_<date>.*`: the console log, `_speed.csv` (medians), `_detail.csv` (every round with code path, compiler and flags), `_summary.md` (one table per mode with the ratio of HiAE to the fastest other algorithm) and, for complete paper runs, `_paper.csv` from `tools/collect_paper.py`. Other options: `--rounds`, `--time-ms`, `--extended` (also AD only), `--impl`, `--kernel`, `--march`, `--cc`, `--snowv auto|on|off`, `--tag`, `--out-dir`; see `bench/run_all.sh --help`. Run it on each machine; `tools/summarize.py` combines several detail CSVs into one Markdown file.

AEGIS-128L uses a 128-bit key. All other rows use 256-bit keys. The nonce is 16 bytes except for AEGIS-256 (32) and AES-256-GCM (12). AES-256-CTR takes a 16-byte initial counter. The OpenSSL adapter reuses fixed-key setup; Intel IPSec MB submits one job per message. Both libraries select their implementations at runtime.

## Run from the repository root

Use GCC or Clang on x86-64 with AES-NI or little-endian ARM64 with hardware AES. Full comparisons require OpenSSL development headers and libcrypto. Rocca, Rocca-S and libaegis sources and their licenses are under `baselines/`.

```sh
make bench-test
make -C bench quick
make benchmark
```

For the IPSec MB SNOW-V on x86-64, install the Intel IPSec MB 1.5 headers and library (Ubuntu package `libipsec-mb-dev`); `SNOWV=ref` builds the built-in SNOW-V instead. Use a distinct output tag for each build or repeat. On a CPU with VAES and AVX-512, a `MARCH=x86-64-v3` build still dispatches to VAES+AVX512 unless `HIAE_IMPL=AES-NI` is given.

```sh
make benchmark SNOWV=1 BENCH_ARGS='--rounds 7 --tag native-snowv'
make benchmark SNOWV=1 MARCH=x86-64-v3 HIAE_IMPL=AES-NI BENCH_ARGS='--rounds 7 --tag v3-snowv'
python3 bench/tools/collect_paper.py --snowv -o bench/results/summary.csv \
  native=bench/results/native-snowv_detail.csv v3=bench/results/v3-snowv_detail.csv
```

For a private install, set `SNOWV_CFLAGS=-I/path/to/include` and `SNOWV_LIBS=/path/to/libIPSec_MB.a`. On Linux, prefix the benchmark command with `taskset -c N` to pin it to an available logical CPU. With other baselines only, omit `SNOWV=1` and collect the resulting detail CSV without `--snowv`.

## Workload and results

Each timed call processes one message. Encryption only and decryption only use zero AD bytes and no tag. Both AEAD operations use 48 bytes of AD. Seal generates a tag, and open verifies a valid tag. The harness prepares ciphertext and tag before timing open. The benchmark repeatedly uses fixed synthetic inputs in hot, out-of-place buffers.

The full matrix has seven lengths (64, 256, 1024, 4096, 8192, 16384 and 65536 bytes) and four modes (protocol `HiAE-rotl40-kernels-four-modes`; the collector also accepts the earlier three-mode files with ten lengths from 16 B and without Rocca). By default it rotates algorithm order across five rounds and targets 50 ms per case per round. Under `bench/results/`, `*_speed.csv` contains median throughput in decimal Gbit/s and `*_detail.csv` contains individual rounds, iteration counts, code paths and flags. The collector recomputes medians and round-to-round spread from full runs. Cycles/byte uses an estimated clock. Quick runs write to `bench/results/quick/` for functional checks.
