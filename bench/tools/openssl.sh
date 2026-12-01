#!/bin/sh
# Compiler flags for AES-256-GCM through OpenSSL (2026-11-02).  Used by the Makefile and run.sh.
#   sh tools/openssl.sh CC cflags|libs
# Prints nothing if no working libcrypto is found; the benchmark is then built without AES-256-GCM.
# Tries, in order: pkg-config libcrypto, plain -lcrypto, and the Homebrew prefixes on macOS.
CC=${1:-cc}
WHAT=$2
probe() {
  # $1 cflags, $2 libs: succeeds if CC compiles and links a program that uses EVP AES-256-GCM
  tmp=${TMPDIR:-/tmp}/hiae_bench_openssl_$$
  printf '%s\n' '#include <openssl/evp.h>' '#include <openssl/crypto.h>' \
    'int main(void) { return EVP_aes_256_gcm() == 0 || OpenSSL_version(0) == 0; }' |
    $CC $1 -x c - -o "$tmp" $2 >/dev/null 2>&1
  r=$?
  rm -f "$tmp" "$tmp.exe"
  return $r
}
emit() {
  if [ "$WHAT" = libs ]; then echo "$2"; else echo "-DBENCH_HAVE_OPENSSL $1"; fi
  exit 0
}
if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists libcrypto 2>/dev/null; then
  c=$(pkg-config --cflags libcrypto); l=$(pkg-config --libs libcrypto)
  probe "$c" "$l" && emit "$c" "$l"
fi
probe "" "-lcrypto" && emit "" "-lcrypto"
if [ "$(uname -s)" = Darwin ]; then
  for d in /opt/homebrew/opt/openssl@3 /usr/local/opt/openssl@3 /opt/homebrew/opt/openssl /usr/local/opt/openssl; do
    [ -d "$d" ] && probe "-I$d/include" "-L$d/lib -lcrypto" && emit "-I$d/include" "-L$d/lib -lcrypto"
  done
fi
exit 0
