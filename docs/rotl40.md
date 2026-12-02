# HiAE ROTL40 (2026-11-30)

This revision uses a 32-byte key, a 16-byte nonce, sixteen 16-byte state words and a 16-byte tag. Words below are listed in logical order immediately before a block. The rotation treats a word as a little-endian 128-bit integer. Each output byte at position `b` reads input byte `(b - 5) mod 16`.

## Block operation

Let `A(x)` be one AES round with an all-zero round key (SubBytes, ShiftRows, MixColumns). For a plaintext block `M`, compute the following with the pre-update state.

```text
T = A(S[0] xor S[1]) xor M
C = T xor ROTL40(S[9])
```

On decryption, recover `M = C xor ROTL40(S[9]) xor A(S[0] xor S[1])`. Both directions absorb the plaintext. To absorb any 16-byte block `X`, compute `T = A(S[0] xor S[1]) xor X`, replace `S[0]` with `A(S[13]) xor T`, and XOR `X` into each of `S[3]` and `S[13]`. Then rotate the sixteen state words one position to the left, moving the updated first word to the end.

## Initialization, AD and tag

Split the key bytes into consecutive 16-byte halves `K0` and `K1`. In the following initial state, `N` is the nonce and `0` is a zero word. The constants are written in byte order.

```text
C0 = 3243f6a8885a308d313198a2e0370734
C1 = 4a4093822299f31d0082efa98ec4e6c8
S  = [C0, K0, C0, N, 0, K0, 0, C1, K1, 0, N xor K1, C0, C1, K1, 0, C0 xor C1]
```

Absorb 32 blocks alternating `K0`, `K1`, starting with `K0`. Absorb the associated data, then process the message. Zero-pad a partial final block in each phase. Emit only the original number of message bytes. With the low-level API (`HiAE_absorb`, `HiAE_enc`, `HiAE_dec`), split intermediate calls at multiples of 16 bytes; a final partial call closes that phase. The `HiAE_stream_*` API buffers partial blocks and accepts chunks of any size.

For the tag, concatenate the original AD length in bits and the original message length in bits, each encoded as an unsigned little-endian 64-bit integer. Absorb this same 16-byte block 32 times. The tag is the XOR of all sixteen final state words. `HiAE_decrypt` checks the supplied tag in constant time, returns 0 on success and clears the output and returns −1 on a mismatch.

## Compatibility and verification

The ROTL40 ciphertext format and initialization differ from the repository's 2025 implementation. A stored file contains ciphertext followed by its tag, with no revision identifier. Use the original implementation and a verified tag to recover older data before sealing it with ROTL40 and a fresh nonce. The C API follows [libhiae](https://github.com/hiae-aead/libhiae): `HiAE_encrypt`/`HiAE_decrypt` are the AEAD functions and take the tag as output/input.

The byte-oriented Python reference regenerates the 17 known-answer vectors, including empty inputs, partial blocks and messages spanning the optimized bulk paths.

```sh
make test-ref   # python3 test/hiae_ref.py, then cmp with test/vectors/
make test       # every backend this CPU supports
make neon-emu   # ARM backends on x86-64, emulated NEON
```
