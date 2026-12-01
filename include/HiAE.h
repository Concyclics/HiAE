#ifndef HIAE_H
#define HIAE_H

/**
 * @file HiAE.h
 * @brief HiAE (High-Throughput Authenticated Encryption), ROTL40 revision (2026-11-30)
 *
 * HiAE is an AES-based AEAD cipher. This library selects the fastest
 * implementation for the running CPU at runtime:
 *
 * | Name          | Requirements                      | Bulk kernel                          |
 * |---------------|-----------------------------------|--------------------------------------|
 * | "VAES+AVX512" | x86-64 AES, VAES, AVX-512 F/VL/BW | per-core assembly kernels            |
 * | "AES-NI"      | x86-64 AES-NI, SSSE3, AVX         | per-core assembly kernels            |
 * | "AES-NI-SSE"  | x86-64 AES-NI, SSSE3              | intrinsics, legacy SSE encoding      |
 * | "SSSE3-VPERM" | x86-64 SSSE3                      | vector-permute AES, constant-time    |
 * | "ARM SHA3"    | AArch64 AES + SHA3 (EOR3)         | per-core assembly kernels            |
 * | "ARM NEON"    | AArch64 AES                       | per-core assembly kernels            |
 * | "NEON-VPERM"  | AArch64                           | vector-permute AES, constant-time    |
 * | "Software"    | any                               | table-based AES (not constant-time)  |
 *
 * The fallback backends (AES-NI-SSE, SSSE3-VPERM, NEON-VPERM, Software) are
 * only compiled when the compiler flags do not already guarantee hardware AES.
 * The assembly kernels (ELF/Mach-O on x86-64 and AArch64) are chosen per
 * microarchitecture; each of those backends falls back to intrinsics.
 *
 * All implementations produce identical output. The wire format is described
 * in docs/rotl40.md; it is not compatible with the 2025 HiAE implementation.
 *
 * Three API levels are provided:
 * 1. All-at-once: HiAE_encrypt(), HiAE_decrypt(), HiAE_mac()
 * 2. Streaming with internal buffering: HiAE_stream_*() (any chunk size)
 * 3. Low-level block-oriented: HiAE_init(), HiAE_absorb(), HiAE_enc(), ...
 *    (every call except the last of a phase must be a multiple of 16 bytes)
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Key size in bytes (256 bits). */
#define HIAE_KEYBYTES 32
/** @brief Nonce size in bytes (128 bits). Never reuse a nonce with the same key. */
#define HIAE_NONCEBYTES 16
/** @brief Authentication tag size in bytes (128 bits). */
#define HIAE_MACBYTES 16

#if defined(_MSC_VER) && !defined(__clang__)
#    define HIAE_STATE_ALIGN __declspec(align(16))
#elif defined(__GNUC__) || defined(__clang__)
#    define HIAE_STATE_ALIGN __attribute__((aligned(16)))
#else
#    define HIAE_STATE_ALIGN
#endif

/**
 * @brief Opaque state for the low-level API.
 *
 * 256 bytes: sixteen 128-bit state words. Do not access the contents. The
 * 16-byte alignment lets supporting SIMD backends work on it in place.
 * Other alignments use a local copy.
 */
typedef struct {
    HIAE_STATE_ALIGN uint8_t opaque[256];
} HiAE_state_t;

/* ------------------------------------------------------------------------- */
/* All-at-once API                                                           */
/* ------------------------------------------------------------------------- */

/**
 * @brief Authenticated encryption.
 *
 * @param key      HIAE_KEYBYTES-byte key
 * @param nonce    HIAE_NONCEBYTES-byte nonce, unique per key
 * @param msg      plaintext (may equal @p ct for in-place encryption)
 * @param ct       ciphertext output, @p msg_len bytes
 * @param msg_len  message length in bytes
 * @param ad       associated data (may be NULL if @p ad_len is 0)
 * @param ad_len   associated data length in bytes
 * @param tag      HIAE_MACBYTES-byte tag output
 * @return 0
 */
int HiAE_encrypt(const uint8_t *key, const uint8_t *nonce, const uint8_t *msg, uint8_t *ct,
                 size_t msg_len, const uint8_t *ad, size_t ad_len, uint8_t *tag);

/**
 * @brief Authenticated decryption.
 *
 * @param msg     plaintext output, @p ct_len bytes (may equal @p ct)
 * @param tag     the expected HIAE_MACBYTES-byte tag
 * @return 0 if the tag is valid; -1 otherwise, in which case @p msg is zeroed
 */
int HiAE_decrypt(const uint8_t *key, const uint8_t *nonce, uint8_t *msg, const uint8_t *ct,
                 size_t ct_len, const uint8_t *ad, size_t ad_len, const uint8_t *tag);

/**
 * @brief MAC-only mode: the tag of HiAE_encrypt() with @p data as AD and an empty message.
 * @return 0
 */
int HiAE_mac(const uint8_t *key, const uint8_t *nonce, const uint8_t *data, size_t data_len,
             uint8_t *tag);

/* ------------------------------------------------------------------------- */
/* Library management                                                        */
/* ------------------------------------------------------------------------- */

/**
 * @brief Detect CPU features and select an implementation.
 *
 * Called automatically (at load time where supported, otherwise on first
 * use). Idempotent.
 * @return 0
 */
int HiAE_init_library(void);

/**
 * @brief Name of the active implementation (see the table at the top of this
 *        file). The string is static.
 */
const char *HiAE_get_implementation_name(void);

/**
 * @brief Force an implementation by name (see HiAE_get_implementation_name()).
 *
 * Pass NULL to restore automatic selection. Not thread-safe: call it before
 * other threads use the library.
 *
 * @return 0 on success; -1 if the name is unknown, the implementation is not
 *         compiled in, or the running CPU does not support it
 */
int HiAE_force_implementation(const char *impl_name);

/**
 * @brief Constant-time comparison of two HIAE_MACBYTES-byte tags.
 * @return 0 if equal, -1 otherwise
 */
int HiAE_verify_tag(const uint8_t *expected_tag, const uint8_t *actual_tag);

/* ------------------------------------------------------------------------- */
/* Streaming API (internal buffering, any chunk size)                        */
/* ------------------------------------------------------------------------- */

/** @brief Phase of a streaming operation. */
typedef enum {
    HIAE_STREAM_INIT  = 0, /**< after HiAE_stream_init() */
    HIAE_STREAM_AD    = 1, /**< absorbing associated data */
    HIAE_STREAM_MSG   = 2, /**< encrypting or decrypting */
    HIAE_STREAM_FINAL = 3 /**< finalized */
} HiAE_stream_phase_t;

/** @brief Direction of a streaming operation. */
typedef enum {
    HIAE_STREAM_MODE_NONE    = 0,
    HIAE_STREAM_MODE_ENCRYPT = 1,
    HIAE_STREAM_MODE_DECRYPT = 2
} HiAE_stream_mode_t;

/** @brief Streaming state. Do not access the fields directly. */
typedef struct {
    HiAE_state_t        state;
    uint8_t             buffer[16];
    size_t              offset;
    uint64_t            ad_len;
    uint64_t            msg_len;
    HiAE_stream_phase_t phase;
    HiAE_stream_mode_t  mode;
} HiAE_stream_state_t;

/** @brief Start a streaming operation. */
void HiAE_stream_init(HiAE_stream_state_t *stream, const uint8_t *key, const uint8_t *nonce);

/** @brief Absorb associated data; any chunk size, all AD before any message data. */
void HiAE_stream_absorb(HiAE_stream_state_t *stream, const uint8_t *ad, size_t ad_len);

/** @brief Encrypt a chunk of any size. */
void HiAE_stream_encrypt(HiAE_stream_state_t *stream, uint8_t *ct, const uint8_t *pt, size_t len);

/**
 * @brief Decrypt a chunk of any size.
 * @warning The output is unauthenticated until HiAE_stream_verify() returns 0.
 */
void HiAE_stream_decrypt(HiAE_stream_state_t *stream, uint8_t *pt, const uint8_t *ct, size_t len);

/** @brief Finish an encryption and output the tag. */
void HiAE_stream_finalize(HiAE_stream_state_t *stream, uint8_t *tag);

/**
 * @brief Finish a decryption and check the tag in constant time.
 * @return 0 if the tag is valid, -1 otherwise
 */
int HiAE_stream_verify(HiAE_stream_state_t *stream, const uint8_t *expected_tag);

/* ------------------------------------------------------------------------- */
/* Low-level API                                                             */
/* ------------------------------------------------------------------------- */

/** @brief Initialize the state with a key and nonce. */
void HiAE_init(HiAE_state_t *state, const uint8_t *key, const uint8_t *nonce);

/**
 * @brief Absorb associated data.
 * @warning Every call except the last must pass a multiple of 16 bytes.
 */
void HiAE_absorb(HiAE_state_t *state, const uint8_t *ad, size_t len);

/**
 * @brief Encrypt; @p ci may equal @p mi.
 * @warning Every call except the last must pass a multiple of 16 bytes.
 */
void HiAE_enc(HiAE_state_t *state, uint8_t *ci, const uint8_t *mi, size_t size);

/**
 * @brief Decrypt; @p mi may equal @p ci. Does not authenticate.
 * @warning Every call except the last must pass a multiple of 16 bytes.
 */
void HiAE_dec(HiAE_state_t *state, uint8_t *mi, const uint8_t *ci, size_t size);

/**
 * @brief Output the tag. @p ad_len and @p msg_len are the total byte counts.
 */
void HiAE_finalize(HiAE_state_t *state, uint64_t ad_len, uint64_t msg_len, uint8_t *tag);

/**
 * @brief Encrypt fewer than 16 bytes without updating the state.
 *
 * For buffering partial blocks: the block must later be processed again in
 * full with HiAE_enc().
 */
void HiAE_enc_partial_noupdate(HiAE_state_t *state, uint8_t *ci, const uint8_t *mi, size_t size);

/** @brief Decrypt fewer than 16 bytes without updating the state. */
void HiAE_dec_partial_noupdate(HiAE_state_t *state, uint8_t *mi, const uint8_t *ci, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* HIAE_H */
