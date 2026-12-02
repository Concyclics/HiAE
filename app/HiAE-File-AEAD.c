/*
 * HiAE-File-AEAD: authenticated file encryption with HiAE (format: docs/file-format.md).
 *
 * The file is cut into chunks that are encrypted independently with HiAE_encrypt (one nonce per
 * chunk: a random 96-bit prefix from the header, the chunk counter and a last-chunk flag; the
 * header is the associated data of every chunk). Decryption releases each chunk only after its
 * tag has been checked, needs memory for a few chunks only, and detects modified, reordered,
 * removed, appended and truncated chunks. Chunks are processed by a pool of threads.
 */
#define _FILE_OFFSET_BITS 64 /* pread/pwrite offsets on 32-bit systems */
#if defined(__linux__)
#    define _GNU_SOURCE
#elif defined(__APPLE__)
#    define _DARWIN_C_SOURCE
#elif !defined(_WIN32)
#    define _POSIX_C_SOURCE 200809L
#endif

#include "HiAE.h"
#include "hiae_app.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#    include <pthread.h>
#    include <sys/stat.h>
#    include <unistd.h>
#    define APP_THREADS 1
#endif

#define HDR_LEN        32
#define TAG_LEN        HIAE_MACBYTES
#define CHUNK_MIN      (1u << 12)
#define CHUNK_MAX      (1u << 26)
#define LAST_FLAG      0x80000000u
/* Defaults measured on a Ryzen 7 9800X3D (docs/file-format.md, "Implementation and defaults"). */
#define DEFAULT_CHUNK  (1u << 20)
#define DEFAULT_THREADS_MAX 4u

static const uint8_t MAGIC[8] = { 'H', 'i', 'A', 'E', 'F', 'I', 'L', 'E' };

typedef struct {
    int         decrypt;
    uint8_t     key[32];
    uint8_t     header[HDR_LEN];
    uint32_t    chunk;
    FILE       *in;
    app_output *out;
    uint64_t    bytes; /* plaintext bytes processed */
    uint32_t    fail_chunk;
    int         auth_failed;
} job_t;

static void
put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t) v;
    p[1] = (uint8_t) (v >> 8);
    p[2] = (uint8_t) (v >> 16);
    p[3] = (uint8_t) (v >> 24);
}

static uint32_t
get_le32(const uint8_t *p)
{
    return (uint32_t) p[0] | (uint32_t) p[1] << 8 | (uint32_t) p[2] << 16 | (uint32_t) p[3] << 24;
}

/* Reads up to n bytes; returns the count, or (size_t)-1 on a read error. */
static size_t
read_full(FILE *in, uint8_t *buf, size_t n)
{
    size_t got = fread(buf, 1, n, in);
    return ferror(in) ? (size_t) -1 : got;
}

/* 1 at end of input, 0 if more data follows, -1 on error. */
static int
at_eof(FILE *in)
{
    int c = getc(in);
    if (c == EOF) return ferror(in) ? -1 : 1;
    return ungetc(c, in) == EOF ? -1 : 0;
}

/* Encrypts or decrypts one chunk in place. buf holds len plaintext bytes (encryption, with
 * room for the tag) or len ciphertext bytes followed by the tag (decryption). Returns 0, or -1
 * if the tag does not verify. */
static int
process_chunk(const job_t *j, uint8_t *buf, size_t len, uint32_t idx, int last)
{
    uint8_t nonce[HIAE_NONCEBYTES];
    memcpy(nonce, j->header + 16, 12);
    put_le32(nonce + 12, idx | (last ? LAST_FLAG : 0u));
    if (!j->decrypt) {
        HiAE_encrypt(j->key, nonce, buf, buf, len, j->header, HDR_LEN, buf + len);
        return 0;
    }
    return HiAE_decrypt(j->key, nonce, buf, buf, len, j->header, HDR_LEN, buf + len);
}

/* Reads the next chunk of the input into buf: plaintext (encryption) or ciphertext and tag
 * (decryption). Sets *len to the plaintext/ciphertext length and *last. Returns 0, -1 after a
 * read error (with a message), or -2 if the input ends inside a chunk tag (truncated file). */
static int
read_chunk(job_t *j, uint8_t *buf, uint32_t idx, size_t *len, int *last)
{
    if (idx >= LAST_FLAG) {
        fprintf(stderr, "error: more than 2^31 chunks\n");
        return -1;
    }
    size_t want = j->chunk + (j->decrypt ? TAG_LEN : 0);
    size_t got  = read_full(j->in, buf, want);
    if (got == (size_t) -1) {
        fprintf(stderr, "error: read failed: %s\n", strerror(errno));
        return -1;
    }
    int eof = got < want ? 1 : at_eof(j->in);
    if (eof < 0) {
        fprintf(stderr, "error: read failed: %s\n", strerror(errno));
        return -1;
    }
    if (j->decrypt && got < TAG_LEN) return -2;
    *len  = j->decrypt ? got - TAG_LEN : got;
    *last = eof;
    return 0;
}

static int
write_chunk(job_t *j, const uint8_t *buf, size_t len)
{
    size_t n = j->decrypt ? len : len + TAG_LEN;
    if (fwrite(buf, 1, n, j->out->f) != n) {
        fprintf(stderr, "error: write failed: %s\n", strerror(errno));
        return -1;
    }
    j->bytes += len;
    return 0;
}

static int
run_single(job_t *j)
{
    uint8_t *buf = malloc((size_t) j->chunk + TAG_LEN);
    if (buf == NULL) {
        fprintf(stderr, "error: out of memory\n");
        return -1;
    }
    int rc = 0;
    for (uint32_t idx = 0;; idx++) {
        size_t len;
        int    last;
        int r = read_chunk(j, buf, idx, &len, &last);
        if (r != 0) {
            j->auth_failed = r == -2;
            j->fail_chunk  = idx;
            rc             = -1;
            break;
        }
        if (process_chunk(j, buf, len, idx, last) != 0) {
            j->auth_failed = 1;
            j->fail_chunk  = idx;
            rc             = -1;
            break;
        }
        if (write_chunk(j, buf, len) != 0) {
            rc = -1;
            break;
        }
        if (last) break;
    }
    app_wipe(buf, (size_t) j->chunk + TAG_LEN);
    free(buf);
    return rc;
}

#ifdef APP_THREADS
/* Positional mode (input and output are regular files): the chunk layout follows from the input
 * size, so every worker reads its chunk with pread, transforms it in place and writes it with
 * pwrite; reading, computing and writing of a chunk stay on one core and run in parallel. */
typedef struct {
    job_t          *job;
    int             in_fd, out_fd;
    uint64_t        n;        /* chunks */
    uint64_t        last_len; /* plaintext/ciphertext bytes of the last chunk */
    pthread_mutex_t mu;
    uint64_t        next;
    int             failed;
} posjob_t;

static int
pread_full(int fd, uint8_t *buf, size_t n, uint64_t off)
{
    while (n > 0) {
        ssize_t r = pread(fd, buf, n, (off_t) off);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        buf += r;
        n -= (size_t) r;
        off += (uint64_t) r;
    }
    return 0;
}

static int
pwrite_full(int fd, const uint8_t *buf, size_t n, uint64_t off)
{
    while (n > 0) {
        ssize_t r = pwrite(fd, buf, n, (off_t) off);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        buf += r;
        n -= (size_t) r;
        off += (uint64_t) r;
    }
    return 0;
}

static void *
pos_worker(void *arg)
{
    posjob_t *p   = arg;
    job_t    *j   = p->job;
    uint64_t  L   = j->chunk;
    uint8_t  *buf = malloc((size_t) L + TAG_LEN);
    int       err = buf == NULL ? 1 : 0; /* 1: I/O or memory, 2: authentication */
    uint64_t  i   = 0;
    while (!err) {
        pthread_mutex_lock(&p->mu);
        int stop = p->failed;
        i        = p->next++;
        pthread_mutex_unlock(&p->mu);
        if (stop || i >= p->n) break;
        int    last = i + 1 == p->n;
        size_t len  = last ? (size_t) p->last_len : (size_t) L;
        if (!j->decrypt) {
            if (pread_full(p->in_fd, buf, len, i * L) != 0) err = 1;
            else {
                process_chunk(j, buf, len, (uint32_t) i, last);
                if (pwrite_full(p->out_fd, buf, len + TAG_LEN, HDR_LEN + i * (L + TAG_LEN)) != 0) err = 1;
            }
        } else if (pread_full(p->in_fd, buf, len + TAG_LEN, HDR_LEN + i * (L + TAG_LEN)) != 0) {
            err = 1;
        } else if (process_chunk(j, buf, len, (uint32_t) i, last) != 0) {
            err = 2;
        } else if (pwrite_full(p->out_fd, buf, len, i * L) != 0) {
            err = 1;
        }
    }
    if (err) {
        pthread_mutex_lock(&p->mu);
        if (err == 2 && (!j->auth_failed || (uint32_t) i < j->fail_chunk)) {
            j->auth_failed = 1;
            j->fail_chunk  = (uint32_t) i;
        }
        if (err == 1 && !p->failed) fprintf(stderr, "error: %s\n", buf == NULL ? "out of memory" : "read or write failed (did the input change?)");
        p->failed = 1;
        pthread_mutex_unlock(&p->mu);
    }
    if (buf != NULL) {
        app_wipe(buf, (size_t) L + TAG_LEN);
        free(buf);
    }
    return NULL;
}

/* in_size: size of the input file; for decryption the header has been read already. */
static int
run_positional(job_t *j, unsigned threads, uint64_t in_size)
{
    posjob_t p;
    memset(&p, 0, sizeof p);
    p.job    = j;
    p.in_fd  = fileno(j->in);
    p.out_fd = fileno(j->out->f);
    uint64_t L = j->chunk;
    if (!j->decrypt) {
        p.n        = in_size == 0 ? 1 : (in_size + L - 1) / L;
        p.last_len = in_size - (p.n - 1) * L;
        j->bytes   = in_size;
    } else {
        uint64_t body = in_size - HDR_LEN;
        p.n           = (body + L + TAG_LEN - 1) / (L + TAG_LEN);
        if (body < TAG_LEN || body - (p.n - 1) * (L + TAG_LEN) < TAG_LEN) {
            j->auth_failed = 1;
            j->fail_chunk  = (uint32_t) (p.n ? p.n - 1 : 0);
            return -1; /* the file ends inside a tag */
        }
        p.last_len = body - (p.n - 1) * (L + TAG_LEN) - TAG_LEN;
        j->bytes   = body - p.n * TAG_LEN;
    }
    if (p.n > LAST_FLAG) {
        fprintf(stderr, "error: more than 2^31 chunks\n");
        return -1;
    }
    if (!j->decrypt && fflush(j->out->f) != 0) return -1; /* the header, written with stdio */
    if ((uint64_t) threads > p.n) threads = (unsigned) p.n;
    pthread_mutex_init(&p.mu, NULL);
    pthread_t *tid     = calloc(threads, sizeof *tid);
    unsigned   started = 0;
    while (tid != NULL && started < threads && pthread_create(&tid[started], NULL, pos_worker, &p) == 0) started++;
    if (started == 0) {
        fprintf(stderr, "error: cannot start threads\n");
        p.failed = 1;
    }
    for (unsigned i = 0; i < started; i++) pthread_join(tid[i], NULL);
    free(tid);
    pthread_mutex_destroy(&p.mu);
    if (p.failed) j->bytes = 0;
    return p.failed ? -1 : 0;
}

/* Pipeline mode (a pipe on either side): the calling thread reads chunks into a ring of slots,
 * workers transform them in place, a writer thread writes them in order. */
enum { SLOT_FREE, SLOT_READY, SLOT_BUSY, SLOT_DONE };

typedef struct {
    uint8_t *buf;
    size_t   len;
    uint32_t idx;
    int      last;
    int      state;
} slot_t;

typedef struct {
    job_t          *job;
    pthread_mutex_t mu;
    pthread_cond_t  cv_free, cv_work, cv_done;
    slot_t         *slots;
    unsigned        nslots;
    uint64_t        produced, next_work;
    int             eof, failed;
} pool_t;

static void
pool_fail(pool_t *p) /* with p->mu held */
{
    p->failed = 1;
    pthread_cond_broadcast(&p->cv_free);
    pthread_cond_broadcast(&p->cv_work);
    pthread_cond_broadcast(&p->cv_done);
}

static void *
worker_main(void *arg)
{
    pool_t *p = arg;
    pthread_mutex_lock(&p->mu);
    for (;;) {
        while (!p->failed && p->next_work >= p->produced && !p->eof) pthread_cond_wait(&p->cv_work, &p->mu);
        if (p->failed || p->next_work >= p->produced) break;
        slot_t *s = &p->slots[p->next_work++ % p->nslots];
        s->state  = SLOT_BUSY;
        pthread_mutex_unlock(&p->mu);
        int bad = process_chunk(p->job, s->buf, s->len, s->idx, s->last);
        pthread_mutex_lock(&p->mu);
        if (bad && !p->failed) {
            p->job->auth_failed = 1;
            p->job->fail_chunk  = s->idx;
            pool_fail(p);
        }
        s->state = SLOT_DONE;
        pthread_cond_signal(&p->cv_done);
    }
    pthread_mutex_unlock(&p->mu);
    return NULL;
}

static void *
writer_main(void *arg)
{
    pool_t *p = arg;
    for (uint64_t seq = 0;; seq++) {
        slot_t *s = &p->slots[seq % p->nslots];
        pthread_mutex_lock(&p->mu);
        while (!p->failed && !(seq < p->produced && s->state == SLOT_DONE) &&
               !(p->eof && seq >= p->produced))
            pthread_cond_wait(&p->cv_done, &p->mu);
        int stop = p->failed || seq >= p->produced;
        pthread_mutex_unlock(&p->mu);
        if (stop) break;
        int bad  = write_chunk(p->job, s->buf, s->len);
        int last = s->last;
        pthread_mutex_lock(&p->mu);
        s->state = SLOT_FREE;
        if (bad) pool_fail(p);
        else pthread_cond_signal(&p->cv_free);
        pthread_mutex_unlock(&p->mu);
        if (bad || last) break;
    }
    return NULL;
}

static int
run_pool(job_t *j, unsigned threads)
{
    pool_t p;
    memset(&p, 0, sizeof p);
    p.job    = j;
    p.nslots = 2 * threads + 2;
    p.slots  = calloc(p.nslots, sizeof *p.slots);
    size_t sz = (size_t) j->chunk + TAG_LEN;
    int    rc = 0;
    if (p.slots == NULL) rc = -1;
    for (unsigned i = 0; rc == 0 && i < p.nslots; i++)
        if ((p.slots[i].buf = malloc(sz)) == NULL) rc = -1;
    if (rc != 0) {
        fprintf(stderr, "error: out of memory\n");
    } else {
        pthread_mutex_init(&p.mu, NULL);
        pthread_cond_init(&p.cv_free, NULL);
        pthread_cond_init(&p.cv_work, NULL);
        pthread_cond_init(&p.cv_done, NULL);
        pthread_t *tid     = calloc(threads + 1, sizeof *tid);
        unsigned   started = 0;
        if (tid != NULL && pthread_create(&tid[0], NULL, writer_main, &p) == 0) {
            started = 1;
            while (started < threads + 1 && pthread_create(&tid[started], NULL, worker_main, &p) == 0)
                started++;
        }
        if (started < threads + 1) {
            fprintf(stderr, "error: cannot start threads\n");
            pthread_mutex_lock(&p.mu);
            pool_fail(&p);
            pthread_mutex_unlock(&p.mu);
        }
        for (uint32_t idx = 0; started == threads + 1; idx++) {
            slot_t *s = &p.slots[idx % p.nslots];
            pthread_mutex_lock(&p.mu);
            while (!p.failed && s->state != SLOT_FREE) pthread_cond_wait(&p.cv_free, &p.mu);
            int stop = p.failed;
            pthread_mutex_unlock(&p.mu);
            if (stop) break;
            size_t len;
            int    last;
            int    bad = read_chunk(j, s->buf, idx, &len, &last);
            pthread_mutex_lock(&p.mu);
            if (bad) {
                if (bad == -2 && !p.failed) {
                    j->auth_failed = 1;
                    j->fail_chunk  = idx;
                }
                pool_fail(&p);
            } else {
                s->len   = len;
                s->idx   = idx;
                s->last  = last;
                s->state = SLOT_READY;
                p.produced++;
                p.eof = last;
                if (last) pthread_cond_broadcast(&p.cv_work);
                else pthread_cond_signal(&p.cv_work);
                pthread_cond_signal(&p.cv_done);
            }
            pthread_mutex_unlock(&p.mu);
            if (bad || last) break;
        }
        if (started < threads + 1) {
            pthread_mutex_lock(&p.mu);
            p.eof = 1;
            pool_fail(&p);
            pthread_mutex_unlock(&p.mu);
        }
        for (unsigned i = 0; i < started; i++) pthread_join(tid[i], NULL);
        free(tid);
        rc = p.failed ? -1 : 0;
        pthread_cond_destroy(&p.cv_free);
        pthread_cond_destroy(&p.cv_work);
        pthread_cond_destroy(&p.cv_done);
        pthread_mutex_destroy(&p.mu);
    }
    for (unsigned i = 0; p.slots != NULL && i < p.nslots; i++) {
        if (p.slots[i].buf != NULL) app_wipe(p.slots[i].buf, sz);
        free(p.slots[i].buf);
    }
    free(p.slots);
    return rc;
}
#endif

/* The earlier format: ciphertext || tag, one HiAE message, nonce given by the user. Two passes
 * over a seekable input: the tag is checked before any plaintext is written. */
static int
legacy_decrypt(const char *in_path, app_output *out, const uint8_t key[32], const uint8_t nonce[16],
               size_t bufsize, uint64_t *bytes)
{
    if (strcmp(in_path, "-") == 0) {
        fprintf(stderr, "error: --legacy needs a file (two passes), not standard input\n");
        return -1;
    }
    FILE *in = fopen(in_path, "rb");
    if (in == NULL) {
        fprintf(stderr, "error: %s: %s\n", in_path, strerror(errno));
        return -1;
    }
    uint8_t *buf = malloc(bufsize);
    uint8_t  tag[TAG_LEN];
    int      rc = -1;
    uint64_t total = 0;
    /* pass 1: count, keeping the last 16 bytes as the tag */
    for (;;) {
        size_t got = buf ? read_full(in, buf, bufsize) : (size_t) -1;
        if (got == (size_t) -1) goto done;
        total += got;
        if (got < bufsize) break;
    }
    if (total < TAG_LEN) {
        fprintf(stderr, "error: %s is shorter than a tag\n", in_path);
        goto done;
    }
    for (int pass = 0; pass < 2; pass++) {
        HiAE_stream_state_t st;
        uint64_t            left = total - TAG_LEN;
        rewind(in);
        HiAE_stream_init(&st, key, nonce);
        while (left > 0) {
            size_t n = left < bufsize ? (size_t) left : bufsize;
            if (read_full(in, buf, n) != n) goto done;
            HiAE_stream_decrypt(&st, buf, buf, n);
            if (pass == 1 && fwrite(buf, 1, n, out->f) != n) goto done;
            left -= n;
        }
        if (read_full(in, tag, TAG_LEN) != TAG_LEN) goto done;
        if (HiAE_stream_verify(&st, tag) != 0) {
            fprintf(stderr, "error: authentication failed (wrong key or nonce, or the file was modified)\n");
            goto done;
        }
    }
    *bytes = total - TAG_LEN;
    rc     = 0;
done:
    if (buf != NULL) {
        app_wipe(buf, bufsize);
        free(buf);
    }
    fclose(in);
    return rc;
}

static void
usage(FILE *f, const char *prog)
{
    fprintf(f,
            "usage: %s encrypt [options] <input|-> <output|->\n"
            "       %s decrypt [options] <input|-> <output|->\n"
            "       %s keygen <key-file>\n"
            "\n"
            "  -K, --key-file FILE  key: 32 raw bytes or 64 hex digits (keygen writes one)\n"
            "  -k, --key HEX        key as 64 hex digits (visible to other users in ps)\n"
            "  -c, --chunk SIZE     encrypt: plaintext bytes per chunk, a power of two from 4K\n"
            "                       to 64M (default 1M); decryption reads it from the header\n"
            "  -t, --threads N      threads for the chunks (default: CPUs, at most %u)\n"
            "  -f, --force          overwrite an existing output file\n"
            "  -q, --quiet          no statistics on standard error\n"
            "      --impl NAME      use this HiAE implementation (e.g. AES-NI, ARM NEON, Software)\n"
            "      --legacy         decrypt the earlier format (ciphertext || tag) with --nonce\n"
            "  -n, --nonce HEX      --legacy: the 32-hex-digit nonce of that file; encrypt: a fixed\n"
            "                       24-hex-digit nonce prefix (test vectors only: never reuse it)\n"
            "\n"
            "Every encryption draws a fresh random nonce prefix. Outputs are written to a temporary\n"
            "file next to the output and renamed once complete (mode 0600).\n",
            prog, prog, prog, DEFAULT_THREADS_MAX);
}

/* Accepts "--name value", "--name=value" and "-x value". */
static const char *
opt_value(int argc, char **argv, int *i, const char *shortname, const char *longname)
{
    const char *a = argv[*i];
    size_t      l = strlen(longname);
    if (strncmp(a, longname, l) == 0 && a[l] == '=') return a + l + 1;
    if ((shortname && strcmp(a, shortname) == 0) || strcmp(a, longname) == 0) {
        if (*i + 1 >= argc) {
            fprintf(stderr, "error: %s needs a value\n", a);
            exit(2);
        }
        return argv[++*i];
    }
    return NULL;
}

int
main(int argc, char **argv)
{
    const char *prog = argv[0];
    if (argc < 2 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        usage(argc < 2 ? stderr : stdout, prog);
        return argc < 2 ? 2 : 0;
    }
    const char *cmd = argv[1];
    if (strcmp(cmd, "keygen") == 0) {
        if (argc != 3) {
            usage(stderr, prog);
            return 2;
        }
        uint8_t key[32];
        if (app_random(key, sizeof key) != 0) {
            fprintf(stderr, "error: no random numbers from the operating system\n");
            return 1;
        }
        int rc = app_write_key_file(argv[2], key);
        app_wipe(key, sizeof key);
        return rc == 0 ? 0 : 1;
    }
    int decrypt = strcmp(cmd, "decrypt") == 0;
    if (!decrypt && strcmp(cmd, "encrypt") != 0) {
        usage(stderr, prog);
        return 2;
    }

    const char *key_hex = NULL, *key_file = NULL, *nonce_hex = NULL, *impl = NULL;
    const char *pos[2]  = { NULL, NULL };
    int         npos = 0, force = 0, quiet = 0, legacy = 0;
    uint64_t    chunk = DEFAULT_CHUNK, threads = 0;
    for (int i = 2; i < argc; i++) {
        const char *v;
        if ((v = opt_value(argc, argv, &i, "-k", "--key")) != NULL) key_hex = v;
        else if ((v = opt_value(argc, argv, &i, "-K", "--key-file")) != NULL) key_file = v;
        else if ((v = opt_value(argc, argv, &i, "-n", "--nonce")) != NULL) nonce_hex = v;
        else if ((v = opt_value(argc, argv, &i, NULL, "--impl")) != NULL) impl = v;
        else if ((v = opt_value(argc, argv, &i, "-c", "--chunk")) != NULL) {
            if (app_parse_size(v, &chunk) != 0 || chunk < CHUNK_MIN || chunk > CHUNK_MAX ||
                (chunk & (chunk - 1)) != 0) {
                fprintf(stderr, "error: --chunk must be a power of two from 4K to 64M\n");
                return 2;
            }
        } else if ((v = opt_value(argc, argv, &i, "-t", "--threads")) != NULL) {
            if (app_parse_size(v, &threads) != 0 || threads < 1 || threads > 1024) {
                fprintf(stderr, "error: --threads must be from 1 to 1024\n");
                return 2;
            }
        } else if (strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--force") == 0) force = 1;
        else if (strcmp(argv[i], "-q") == 0 || strcmp(argv[i], "--quiet") == 0) quiet = 1;
        else if (strcmp(argv[i], "--legacy") == 0) legacy = 1;
        else if (argv[i][0] == '-' && argv[i][1] != 0) {
            fprintf(stderr, "error: unknown option %s\n", argv[i]);
            return 2;
        } else if (npos < 2) pos[npos++] = argv[i];
        else {
            usage(stderr, prog);
            return 2;
        }
    }
    if (npos != 2 || (key_hex == NULL) == (key_file == NULL)) {
        if (npos == 2) fprintf(stderr, "error: give the key with exactly one of -K/--key-file and -k/--key\n");
        else usage(stderr, prog);
        return 2;
    }
    if (legacy && (!decrypt || nonce_hex == NULL)) {
        fprintf(stderr, "error: --legacy decrypts only, and needs --nonce\n");
        return 2;
    }
    if (decrypt && !legacy && nonce_hex != NULL) {
        fprintf(stderr, "error: --nonce is for encryption test vectors and --legacy only\n");
        return 2;
    }
    if (impl != NULL && HiAE_force_implementation(impl) != 0) {
        fprintf(stderr, "error: implementation %s is not available on this CPU or build\n", impl);
        return 2;
    }

    job_t j;
    memset(&j, 0, sizeof j);
    j.decrypt = decrypt;
    if (app_load_key(key_hex, key_file, j.key) != 0) return 2;

    unsigned nthreads = (unsigned) threads;
    if (nthreads == 0) {
        nthreads = app_cpu_count();
        if (nthreads > DEFAULT_THREADS_MAX) nthreads = DEFAULT_THREADS_MAX;
    }
#ifndef APP_THREADS
    nthreads = 1;
#endif

    app_output out;
    FILE      *in = NULL;
    int        rc = 1;
    double     t0 = 0;
    if (!legacy && (in = app_open_input(pos[0])) == NULL) goto wipe;
    if (app_output_open(&out, pos[1], force) != 0) goto close_in;
    j.in  = in;
    j.out = &out;

    if (legacy) {
        uint8_t nonce[HIAE_NONCEBYTES];
        if (app_parse_hex(nonce_hex, nonce, sizeof nonce) != 0) {
            fprintf(stderr, "error: --nonce must be 32 hex digits\n");
            goto abort;
        }
        t0 = app_now();
        if (legacy_decrypt(pos[0], &out, j.key, nonce, (size_t) chunk, &j.bytes) != 0) goto abort;
    } else if (!decrypt) {
        memcpy(j.header, MAGIC, 8);
        j.header[8] = 1; /* format version */
        j.header[9] = 1; /* HiAE (ROTL40 revision), 256-bit key, 128-bit tag */
        put_le32(j.header + 12, (uint32_t) chunk);
        if (nonce_hex != NULL) {
            if (app_parse_hex(nonce_hex, j.header + 16, 12) != 0) {
                fprintf(stderr, "error: an encryption --nonce is a 24-hex-digit prefix\n");
                goto abort;
            }
        } else if (app_random(j.header + 16, 12) != 0) {
            fprintf(stderr, "error: no random numbers from the operating system\n");
            goto abort;
        }
        j.chunk = (uint32_t) chunk;
        t0      = app_now();
        if (fwrite(j.header, 1, HDR_LEN, out.f) != HDR_LEN) {
            fprintf(stderr, "error: write failed: %s\n", strerror(errno));
            goto abort;
        }
    } else {
        size_t got = read_full(in, j.header, HDR_LEN);
        if (got != HDR_LEN || memcmp(j.header, MAGIC, 8) != 0) {
            fprintf(stderr, "error: %s is not a HiAE-File-AEAD file (files of the earlier format need --legacy)\n",
                    pos[0]);
            goto abort;
        }
        uint32_t c = get_le32(j.header + 12);
        if (j.header[8] != 1 || j.header[9] != 1 || j.header[10] || j.header[11] ||
            get_le32(j.header + 28) != 0 || c < CHUNK_MIN || c > CHUNK_MAX || (c & (c - 1)) != 0) {
            fprintf(stderr, "error: %s: unsupported format version or invalid header\n", pos[0]);
            goto abort;
        }
        j.chunk = c;
        t0      = app_now();
    }

    if (!legacy) {
#ifdef APP_THREADS
        struct stat sb;
        int         seekable = out.path != NULL && fstat(fileno(in), &sb) == 0 && S_ISREG(sb.st_mode);
        int         r        = nthreads == 1 ? run_single(&j)
                               : seekable    ? run_positional(&j, nthreads, (uint64_t) sb.st_size)
                                             : run_pool(&j, nthreads);
#else
        int r = run_single(&j);
#endif
        if (r != 0) {
            if (j.auth_failed && decrypt)
                fprintf(stderr, "error: authentication failed at chunk %u (wrong key, or the file was "
                                "modified, reordered or truncated)%s\n",
                        (unsigned) j.fail_chunk,
                        out.path == NULL ? "; the plaintext written so far is authentic but incomplete" : "");
            goto abort;
        }
    }
    if (app_output_commit(&out) != 0) goto close_in;
    rc = 0;
    if (!quiet) {
        double dt = app_now() - t0;
        fprintf(stderr, "%s %llu bytes in %.3f s: %.2f GB/s (%s, %u thread%s, %u KiB chunks)\n",
                decrypt ? "decrypted" : "encrypted", (unsigned long long) j.bytes, dt,
                dt > 0 ? (double) j.bytes / dt / 1e9 : 0.0, HiAE_get_implementation_name(),
                legacy ? 1u : nthreads, (legacy || nthreads == 1) ? "" : "s",
                (unsigned) ((legacy ? chunk : j.chunk) >> 10));
    }
    goto close_in;
abort:
    app_output_abort(&out);
close_in:
    if (in != NULL && in != stdin) fclose(in);
wipe:
    app_wipe(j.key, sizeof j.key);
    return rc;
}
