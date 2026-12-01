#!/bin/sh
# Print the compiler flags for this machine (2026-11-02).  Used by the Makefile and run.sh; prints FAIL
# (and exits 1) if no candidate works on ARM64.
#   sh tools/archflags.sh CC [MARCH]
# x86-64: -march=MARCH -maes (MARCH defaults to native).
# ARM64:  -march=MARCH if MARCH is given; otherwise the first of
#           -mcpu=native, -march=native, -mcpu=apple-m1 (macOS only), no flag, -march=armv8-a+crypto
#         with which CC compiles a NEON AES test.  The compilers differ: -march=native+crypto is not
#         accepted everywhere, and Apple clang before 15 rejects -march=native.
CC=${1:-cc}
MARCH=$2
case $(uname -m) in
  x86_64|amd64)
    echo "-march=${MARCH:-native} -maes"
    exit 0 ;;
  aarch64|arm64) ;;
  *)
    echo "unsupported architecture $(uname -m): needs x86-64 with AES-NI or ARM64 with the crypto extensions" >&2
    exit 1 ;;
esac
if [ -n "$MARCH" ]; then
  echo "-march=$MARCH"
  exit 0
fi
probe() {
  # $1: flags.  Succeeds if CC compiles NEON AES code with them and defines the macros src/hiae.h checks.
  printf '%s\n' \
    '#include <arm_neon.h>' \
    '#if !((defined(__ARM_FEATURE_CRYPTO) || defined(__ARM_FEATURE_AES)) && defined(__ARM_NEON))' \
    '#error no AES' \
    '#endif' \
    'uint8x16_t f(uint8x16_t a, uint8x16_t b) { return vaesmcq_u8(vaeseq_u8(a, b)); }' |
    $CC $1 -x c -c - -o /dev/null >/dev/null 2>&1
}
CANDIDATES="-mcpu=native -march=native"
[ "$(uname -s)" = Darwin ] && CANDIDATES="$CANDIDATES -mcpu=apple-m1"
for f in $CANDIDATES; do
  if probe "$f"; then echo "$f"; exit 0; fi
done
if probe ""; then echo ""; exit 0; fi
if probe "-march=armv8-a+crypto"; then echo "-march=armv8-a+crypto"; exit 0; fi
echo "$CC cannot compile NEON AES code with -mcpu=native, -march=native or -march=armv8-a+crypto;" \
     "set MARCH (e.g. MARCH=armv8.2-a+crypto) or CC" >&2
echo FAIL
exit 1
