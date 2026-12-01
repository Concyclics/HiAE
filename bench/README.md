# HiAE performance benchmark

The harness compiles the HiAE library sources (`../src`, public API in `../include/HiAE.h`). The library selects its backend at runtime; `--impl NAME` (or `make ... HIAE_IMPL=NAME`) forces one of the backends in [docs/backends.md](../docs/backends.md) (the fallback backends exist only in builds whose `MARCH` lacks AES-NI + AVX, e.g. `MARCH=x86-64`), and the CSV `CodePath` column records the backend that ran. It exercises each enabled algorithm with known-answer tests, invalid-tag checks and 1,501 AEAD round trips before timing.

| Implementation | Encryption only | AEAD seal and open | Tag bytes |
|---|---|---|---:|
| HiAE ROTL40 | `HiAE_init` + `HiAE_enc` | `HiAE_encrypt` / `HiAE_decrypt` | 16 |
| libaegis AEGIS-128L | stream_xor | Detached AEGIS-128L | 16 |
| libaegis AEGIS-256 | stream_xor | Detached AEGIS-256 | 16 |
| Rocca-S reference | Initialization and encryption | Rocca-S | 32 |
| OpenSSL EVP | AES-256-CTR | AES-256-GCM | 16 |
| Intel IPSec MB 1.5 (optional on x86-64) | SNOW-V | SNOW-V-GCM | 16 |

AEGIS-128L uses a 128-bit key. All other rows use 256-bit keys. The nonce is 16 bytes except for AEGIS-256 (32) and AES-256-GCM (12). AES-256-CTR takes a 16-byte initial counter. The OpenSSL adapter reuses fixed-key setup; Intel IPSec MB submits one job per message. Both libraries select their implementations at runtime.

## Run from the repository root

Use GCC or Clang on x86-64 with AES-NI or little-endian ARM64 with hardware AES. Full comparisons require OpenSSL development headers and libcrypto. Rocca-S and libaegis sources and their licenses are under `baselines/`.

```sh
make bench-test
make -C bench quick
make benchmark
```

For all five baselines, install the Intel IPSec MB 1.5 headers and library (Ubuntu package `libipsec-mb-dev`). Use a distinct output tag for each build or repeat. On a CPU with VAES and AVX-512, a `MARCH=x86-64-v3` build still dispatches to VAES+AVX512 unless `HIAE_IMPL=AES-NI` is given.

```sh
make benchmark SNOWV=1 BENCH_ARGS='--rounds 7 --tag native-snowv'
make benchmark SNOWV=1 MARCH=x86-64-v3 HIAE_IMPL=AES-NI BENCH_ARGS='--rounds 7 --tag v3-snowv'
python3 bench/tools/collect_paper.py --snowv -o bench/results/summary.csv \
  native=bench/results/native-snowv_detail.csv v3=bench/results/v3-snowv_detail.csv
```

For a private install, set `SNOWV_CFLAGS=-I/path/to/include` and `SNOWV_LIBS=/path/to/libIPSec_MB.a`. On Linux, prefix the benchmark command with `taskset -c N` to pin it to an available logical CPU. With other baselines only, omit `SNOWV=1` and collect the resulting detail CSV without `--snowv`.

## Workload and results

Each timed call processes one message. Encryption only uses zero AD bytes and emits no tag. Both AEAD operations use 48 bytes of AD. Seal generates a tag, and open verifies a valid tag. The harness prepares ciphertext and tag before timing open. The benchmark repeatedly uses fixed synthetic inputs in hot, out-of-place buffers.

The full matrix has ten lengths from 16 B through 64 KiB. By default it rotates algorithm order across five rounds and targets 50 ms per case per round. Under `bench/results/`, `*_speed.csv` contains median throughput in decimal Gbit/s and `*_detail.csv` contains individual rounds, iteration counts, code paths and flags. The collector recomputes medians and round-to-round spread from full runs. Cycles/byte uses an estimated clock. Quick runs write to `bench/results/quick/` for functional checks.
