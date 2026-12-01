# HiAE-File-AEAD file format (version 1)

`app/HiAE-File-AEAD` encrypts a file as a sequence of independently authenticated chunks, in the
manner of the STREAM construction (Hoang, Reyhanitabar, Rogaway, Vizár, CRYPTO 2015): every chunk
is one HiAE message with its own nonce and tag, and the nonce encodes the chunk's position and
whether it is the last one. A reader can therefore release each chunk as soon as its tag checks,
needs memory for a few chunks only, and still detects any change, reordering, removal, addition
or truncation of chunks. `test/app_ref.py` is an independent Python implementation of this page.

## Layout

```
header (32 bytes) || chunk 0 || chunk 1 || ... || chunk n-1
chunk i = HiAE ciphertext of plaintext piece i || 16-byte tag
```

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | magic `HiAEFILE` (48 69 41 45 46 49 4c 45) |
| 8 | 1 | format version, 1 |
| 9 | 1 | algorithm, 1: HiAE (ROTL40 revision, `docs/rotl40.md`), 256-bit key, 128-bit tag |
| 10 | 2 | reserved, zero |
| 12 | 4 | chunk size `L` in plaintext bytes, unsigned little-endian; a power of two, 2^12 to 2^26 |
| 16 | 12 | nonce prefix `P`, random for every encryption |
| 28 | 4 | reserved, zero |

The plaintext is cut into pieces of exactly `L` bytes, except the last piece, which has 1 to `L`
bytes. An empty plaintext is a single empty last piece. For piece `i` (`0 <= i < 2^31`):

```
nonce_i  = P || LE32(i | 2^31 if i is the last piece else i)        (16 bytes)
(c_i, t_i) = HiAE_encrypt(key, nonce_i, piece_i, ad = header)
```

The whole header is the associated data of every chunk, so the chunk size, the version and the
prefix are authenticated with each chunk. The file size is `32 + m + 16 n` for `m` plaintext bytes
in `n = max(1, ceil(m / L))` chunks.

## Decryption

A reader checks the magic, version, algorithm, the zero reserved fields and the chunk size, then
reads `L + 16` bytes at a time. A read that ends at the end of the file is the last chunk (also
when it is full); every other read is a full chunk. Chunk `i` is decrypted with the flag that its
position implies, and is released only if its tag verifies. Consequently:

- a modified header, ciphertext or tag fails the tag of the first affected chunk;
- reordered or duplicated chunks fail (their counter differs from their position);
- a file cut at a chunk boundary fails, since the new final chunk was encrypted without the last
  flag; a file cut inside a chunk fails that chunk's tag, or is too short for a tag;
- appended data fails, since the true last chunk is then read with the flag cleared, or is read
  together with the appended bytes;
- a wrong key fails the first chunk.

`HiAE-File-AEAD` writes the plaintext to a temporary file next to the output and renames it into
place after the last chunk verifies; on any failure the temporary file is removed. Writing to
standard output (`-`) releases the verified chunks as they come, so on a failure the consumer has
an authentic but incomplete prefix, and the tool exits with status 1.

## Limits and nonces

- At most 2^31 chunks: 8 TiB with 4 KiB chunks, 2 PiB with 1 MiB chunks, 128 PiB with 64 MiB.
- The 96-bit prefix is drawn from the operating system's random number generator for every
  encryption. Two files encrypted under the same key reuse nonces only if their prefixes collide:
  with `q` files the probability is about `q^2 / 2^97`, below 2^-33 for 2^32 files per key. The
  `--nonce` option of `encrypt` fixes the prefix for test vectors only.
- The HiAE nonce/key requirements are those of `docs/rotl40.md`: a key/nonce pair encrypts one
  message. Chunks of one file never share a nonce (distinct counters), and the prefix separates
  files.

## Earlier format

Version 0 of the tool wrote `HiAE_encrypt(key, nonce, file, ad = empty) || tag`, with the nonce
supplied by the user on the command line. `HiAE-File-AEAD decrypt --legacy --nonce HEX` still reads
such files: it reads the input twice (tag check first, then the plaintext), so the input must be a
file rather than a pipe. The tool no longer writes this format.

## HiAE-MAC

`app/HiAE-MAC` prints `HiAE_mac(key, nonce, data)`: the tag of an empty message with the file as
associated data. It needs an explicit 32-hex-digit nonce; as for encryption, a key/nonce pair
authenticates one message. `--verify TAG` compares in constant time and sets the exit status.

## Implementation and defaults

With an input file and an output file, each worker thread reads a chunk at its position
(`pread`), transforms it in place and writes it at its position (`pwrite`); the layout follows from
the input size. With a pipe on either side, one thread reads, the workers transform and one thread
writes in order. Memory: threads x chunk size for files, (2 x threads + 2) x chunk size for pipes.

Defaults: 1 MiB chunks and min(CPUs, 4) threads. Measured on a Ryzen 7 9800X3D (WSL2, GCC 13.3,
1 GiB file in /dev/shm, GB/s, medians of 7 runs), with an EPYC 9654 under native Linux for
comparison:

| Run | 1 thread | 2 | 4 | 8 |
|---|---:|---:|---:|---:|
| 9800X3D, decrypt file to file, 1 MiB chunks | 4.5 | 7.3 | 7.3 | 6.3 |
| 9800X3D, decrypt file to file, 4 MiB chunks | 4.6 | 6.8 | 7.2 | 6.4 |
| 9800X3D, encrypt file to standard output (discarded), 256 KiB / 1 MiB / 4 MiB | 11.3 / 11.1 / 11.4 | 4.4 / 10.5 / 15.2 | 4.6 / 9.8 / 13.6 | 4.3 / 9.5 / 9.4 |
| 9800X3D, `cat file \|` encrypt to standard output, 1 MiB chunks | 1.2 | 1.2 | 1.2 | 1.1 |
| EPYC 9654, encrypt file to file, 1 MiB chunks | 2.0 | 2.5 | 2.4 | 2.4 |

HiAE itself runs at more than 30 GB/s per core on both processors, so the tool is bound by reading,
copying and writing: two to four threads gain up to 60% on files, more threads lose a little, and
a pipe limits everything to its own throughput. Encrypting file to file on the 9800X3D reaches
6-7 GB/s with 2-4 threads, but varies by a factor of three between runs (memory of the WSL2 virtual
machine); on Linux a single output file is written at the page-cache rate whatever the thread
count. 1 MiB chunks are as fast as 4 MiB ones for files, need a quarter of the memory and release
plaintext in smaller steps; chunks of 256 KiB and less cost throughput with several threads in the
pipe mode. On slower cores, where HiAE rather than the I/O is the limit, the threads share the
computation.
