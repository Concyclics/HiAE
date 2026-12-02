#!/bin/sh
# Tests of HiAE-File-AEAD and HiAE-MAC: round trips, the file format against test/app_ref.py
# (independent Python reference), pipes, tampering, legacy files, MAC and option handling.
# usage: sh test/test_apps.sh BINDIR
B=${1:-bin}
FA="$B/HiAE-File-AEAD"
MAC="$B/HiAE-MAC"
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d "${TMPDIR:-/tmp}/hiae-apps.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT INT TERM
pass=0
fail=0
ok() { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
check() { if "$@"; then ok; else bad "$*"; fi; }
PY=
if command -v python3 >/dev/null 2>&1; then PY=python3; fi

mkdata() { # mkdata FILE SIZE: deterministic bytes
    head -c "$2" /dev/zero | tr '\0' 'a' > "$1.tmp"
    if [ -n "$PY" ]; then
        $PY -c "import hashlib,sys;open(sys.argv[1],'wb').write(hashlib.shake_256(sys.argv[2].encode()).digest(int(sys.argv[2])))" "$1" "$2"
    else mv "$1.tmp" "$1"; fi
    rm -f "$1.tmp"
}
flip() { # flip FILE OFFSET: changes one byte
    v=$(dd if="$1" bs=1 skip="$2" count=1 2>/dev/null | od -An -tu1 | tr -d ' ')
    printf "\\$(printf '%03o' $(((v + 1) % 256)))" | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
}
expect_fail() { # expect_fail OUTPUT CMD...: the command fails and leaves no output file
    out=$1
    shift
    if "$@" >/dev/null 2>&1; then bad "accepted: $*"; elif [ -e "$out" ]; then bad "left $out: $*"; else ok; fi
}

KEY="$T/key"
check "$FA" keygen "$KEY"
check test "$(wc -c < "$KEY" | tr -d ' ')" = 65
if ls -l "$KEY" | grep -q '^-rw-------'; then ok; else bad "key file mode"; fi
expect_fail "$T/none" "$FA" keygen "$KEY"
KHEX=$(head -c 64 "$KEY")
NONCE=000102030405060708090a0b0c0d0e0f
PREFIX=a0a1a2a3a4a5a6a7a8a9aaab

# round trips, chunk 4 KiB, 1 and 4 threads, and the format against the reference
for n in 0 1 15 16 17 4095 4096 4097 8192 12293 20000; do
    mkdata "$T/m$n" $n
    for t in 1 4; do
        rm -f "$T/c" "$T/d"
        "$FA" encrypt -q -K "$KEY" -c 4K -t $t "$T/m$n" "$T/c" && "$FA" decrypt -q -K "$KEY" -t $t "$T/c" "$T/d"
        check cmp -s "$T/m$n" "$T/d"
        chunks=$(((n + 4095) / 4096)); [ $chunks -eq 0 ] && chunks=1
        check test "$(wc -c < "$T/c" | tr -d ' ')" = $((32 + n + 16 * chunks))
    done
    if [ -n "$PY" ]; then
        rm -f "$T/c"
        "$FA" encrypt -q -k "$KHEX" -n $PREFIX -c 4K "$T/m$n" "$T/c"
        $PY "$HERE/app_ref.py" encrypt "$KHEX" $PREFIX 4096 "$T/m$n" "$T/r"
        check cmp -s "$T/c" "$T/r"
    fi
done
# two encryptions of the same file differ (random nonce prefix)
"$FA" encrypt -q -K "$KEY" "$T/m17" "$T/e1"; "$FA" encrypt -q -K "$KEY" "$T/m17" "$T/e2"
if cmp -s "$T/e1" "$T/e2"; then bad "nonce prefix repeated"; else ok; fi

# larger file, default chunk, several thread counts, pipes
mkdata "$T/big" 5000017
for t in 1 2 3 8; do
    rm -f "$T/c" "$T/d"
    "$FA" encrypt -q -K "$KEY" -t $t "$T/big" "$T/c" && "$FA" decrypt -q -K "$KEY" -t $((9 - t)) "$T/c" "$T/d"
    check cmp -s "$T/big" "$T/d"
done
"$FA" encrypt -q -K "$KEY" -c 64K - - < "$T/big" | "$FA" decrypt -q -K "$KEY" - - > "$T/d"
check cmp -s "$T/big" "$T/d"

# tampering: 4 chunks of 4 KiB (12293 bytes), each 4112 bytes after the 32-byte header
rm -f "$T/c"
"$FA" encrypt -q -K "$KEY" -c 4K "$T/m12293" "$T/c"
size=$(wc -c < "$T/c" | tr -d ' ')
pipe_decrypt() { cat "$1" | "$FA" decrypt -q -t 4 -K "$KEY" - "$2"; }   # pipeline mode
tampered() { # tampered FILE: rejected sequentially, in positional mode and through a pipe
    expect_fail "$T/o" "$FA" decrypt -q -t 1 -K "$KEY" "$1" "$T/o"
    expect_fail "$T/o" "$FA" decrypt -q -t 4 -K "$KEY" "$1" "$T/o"
    expect_fail "$T/o" pipe_decrypt "$1" "$T/o"
}
for off in 0 9 13 20 31 32 4100 8256 $((size - 1)); do
    cp "$T/c" "$T/x"; flip "$T/x" $off
    tampered "$T/x"
done
head -c $((32 + 3 * 4112)) "$T/c" > "$T/x"              # last chunk removed
tampered "$T/x"
head -c $((size - 7)) "$T/c" > "$T/x"                    # cut inside the last chunk
tampered "$T/x"
head -c 40 "$T/c" > "$T/x"                               # cut inside the first tag
tampered "$T/x"
{ head -c 32 "$T/c"; tail -c +$((33 + 4112)) "$T/c" | head -c 4112; tail -c +33 "$T/c" | head -c 4112; tail -c +$((33 + 2 * 4112)) "$T/c"; } > "$T/x"
tampered "$T/x"                                          # chunks 0 and 1 swapped
cp "$T/c" "$T/x"; printf x >> "$T/x"                     # appended byte
tampered "$T/x"
"$FA" keygen "$T/key2"
expect_fail "$T/o" "$FA" decrypt -q -K "$T/key2" "$T/c" "$T/o"  # wrong key
expect_fail "$T/o" "$FA" decrypt -q -t 4 -K "$T/key2" "$T/c" "$T/o"
check test ! -e "$T/o"

# legacy files (ciphertext || tag, nonce given)
if [ -n "$PY" ]; then
    for n in 0 17 4097; do
        $PY "$HERE/app_ref.py" legacy-encrypt "$KHEX" $NONCE "$T/m$n" "$T/l"
        rm -f "$T/d"
        "$FA" decrypt -q --legacy -n $NONCE -K "$KEY" "$T/l" "$T/d"
        check cmp -s "$T/m$n" "$T/d"
    done
    flip "$T/l" 3
    expect_fail "$T/o" "$FA" decrypt -q --legacy -n $NONCE -K "$KEY" "$T/l" "$T/o"
fi

# MAC
for n in 0 17 20000; do
    tag=$("$MAC" -q -K "$KEY" -n $NONCE "$T/m$n" | cut -d' ' -f1)
    if [ -n "$PY" ]; then check test "$tag" = "$($PY "$HERE/app_ref.py" mac "$KHEX" $NONCE "$T/m$n")"; fi
    check test "$tag" = "$("$MAC" -q -k "$KHEX" -n $NONCE - < "$T/m$n" | cut -d' ' -f1)"
    check "$MAC" -q -K "$KEY" -n $NONCE --verify "$tag" "$T/m$n"
done
expect_fail "$T/none" "$MAC" -q -K "$KEY" -n $NONCE --verify 00000000000000000000000000000000 "$T/m17"
tagbig=$("$MAC" -q -K "$KEY" -n $NONCE "$T/big" | cut -d' ' -f1)
check test ${#tagbig} = 32

# options
expect_fail "$T/o" "$FA" encrypt -q "$T/m17" "$T/o"                       # no key
expect_fail "$T/o" "$FA" encrypt -q -k 1926 "$T/m17" "$T/o"               # short key
expect_fail "$T/o" "$FA" encrypt -q -K "$KEY" -c 3000 "$T/m17" "$T/o"     # not a power of two
expect_fail "$T/o" "$FA" decrypt -q -K "$KEY" "$T/m17" "$T/o"             # not an encrypted file
expect_fail "$T/none" "$MAC" -q -K "$KEY" "$T/m17"                        # no nonce
cp "$T/m17" "$T/exists"
if "$FA" encrypt -q -K "$KEY" "$T/m1" "$T/exists" 2>/dev/null; then bad "overwrote without -f"; else ok; fi
check cmp -s "$T/m17" "$T/exists"
check "$FA" encrypt -q -f -K "$KEY" "$T/m1" "$T/exists"
if "$FA" encrypt -q --impl Software -K "$KEY" "$T/m4097" "$T/s" 2>/dev/null; then
    check "$FA" decrypt -q -K "$KEY" "$T/s" "$T/sd"; check cmp -s "$T/m4097" "$T/sd"
fi

echo "apps: $pass passed, $fail failed${PY:+ (format checked against test/app_ref.py)}"
[ $fail -eq 0 ]
