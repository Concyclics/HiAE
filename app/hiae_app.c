/* Helpers shared by the HiAE command-line tools; see hiae_app.h. */
#if defined(__linux__)
#    define _GNU_SOURCE /* sched_getaffinity, getrandom, mkstemp, fileno */
#elif defined(__APPLE__)
#    define _DARWIN_C_SOURCE
#elif !defined(_WIN32)
#    define _POSIX_C_SOURCE 200809L
#endif

#include "hiae_app.h"

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#    include <fcntl.h>
#    include <io.h>
#    include <windows.h>
#    include <bcrypt.h>
#    ifdef _MSC_VER
#        pragma comment(lib, "bcrypt")
#    endif
#else
#    include <fcntl.h>
#    include <sys/stat.h>
#    include <time.h>
#    include <unistd.h>
#    if defined(__linux__)
#        include <sched.h>
#        if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))
#            include <sys/random.h>
#            define APP_HAVE_GETRANDOM 1
#        endif
#    elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#        define APP_HAVE_ARC4RANDOM 1
#    endif
#endif

static int
hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int
app_parse_hex(const char *s, uint8_t *out, size_t n)
{
    if (s == NULL || strlen(s) != 2 * n) return -1;
    for (size_t i = 0; i < n; i++) {
        int hi = hexval((unsigned char) s[2 * i]), lo = hexval((unsigned char) s[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t) (hi << 4 | lo);
    }
    return 0;
}

int
app_load_key(const char *hex, const char *path, uint8_t key[32])
{
    if (hex != NULL) {
        if (app_parse_hex(hex, key, 32) != 0) {
            fprintf(stderr, "error: the key must be exactly 64 hex digits (32 bytes)\n");
            return -1;
        }
        return 0;
    }
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        fprintf(stderr, "error: %s: %s\n", path, strerror(errno));
        return -1;
    }
    uint8_t buf[160];
    size_t  n = fread(buf, 1, sizeof buf, f);
    int     bad = ferror(f) || !feof(f);
    fclose(f);
    int rc = -1;
    if (!bad && n == 32) {
        memcpy(key, buf, 32); /* raw key */
        rc = 0;
    } else if (!bad) {
        size_t a = 0, b = n; /* hex key with surrounding white space */
        while (a < b && isspace(buf[a])) a++;
        while (b > a && isspace(buf[b - 1])) b--;
        char text[65];
        if (b - a == 64) {
            memcpy(text, buf + a, 64);
            text[64] = 0;
            rc = app_parse_hex(text, key, 32);
            app_wipe(text, sizeof text);
        }
    }
    app_wipe(buf, sizeof buf);
    if (rc != 0) fprintf(stderr, "error: %s: a key file holds 32 raw bytes or 64 hex digits\n", path);
    return rc;
}

int
app_write_key_file(const char *path, const uint8_t key[32])
{
    char text[66];
    for (int i = 0; i < 32; i++) snprintf(text + 2 * i, 3, "%02x", key[i]);
    text[64] = '\n';
    text[65] = 0;
    int rc = -1;
#if defined(_WIN32)
    FILE *f = fopen(path, "wbx");
#else
    int   fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    FILE *f  = fd < 0 ? NULL : fdopen(fd, "wb");
    if (fd >= 0 && f == NULL) close(fd);
#endif
    if (f == NULL) {
        fprintf(stderr, "error: %s: %s\n", path, strerror(errno));
    } else {
        rc = fwrite(text, 1, 65, f) == 65 ? 0 : -1;
        if (fclose(f) != 0) rc = -1;
        if (rc != 0) fprintf(stderr, "error: %s: write failed\n", path);
    }
    app_wipe(text, sizeof text);
    return rc;
}

int
app_random(uint8_t *buf, size_t n)
{
#if defined(_WIN32)
    return BCRYPT_SUCCESS(BCryptGenRandom(NULL, buf, (ULONG) n, BCRYPT_USE_SYSTEM_PREFERRED_RNG)) ? 0
                                                                                                 : -1;
#elif defined(APP_HAVE_ARC4RANDOM)
    arc4random_buf(buf, n);
    return 0;
#else
#    if defined(APP_HAVE_GETRANDOM)
    size_t done = 0;
    while (done < n) {
        ssize_t r = getrandom(buf + done, n - done, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        done += (size_t) r;
    }
    if (done == n) return 0;
#    endif
    FILE *f = fopen("/dev/urandom", "rb");
    if (f == NULL) return -1;
    size_t got = fread(buf, 1, n, f);
    fclose(f);
    return got == n ? 0 : -1;
#endif
}

double
app_now(void)
{
#if defined(_WIN32)
    LARGE_INTEGER c, f;
    QueryPerformanceCounter(&c);
    QueryPerformanceFrequency(&f);
    return (double) c.QuadPart / (double) f.QuadPart;
#else
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double) t.tv_sec + 1e-9 * (double) t.tv_nsec;
#endif
}

int
app_parse_size(const char *s, uint64_t *out)
{
    char              *end;
    unsigned long long v = strtoull(s, &end, 10);
    if (end == s) return -1;
    unsigned shift = 0;
    if (*end == 'K' || *end == 'k') shift = 10, end++;
    else if (*end == 'M' || *end == 'm') shift = 20, end++;
    else if (*end == 'G' || *end == 'g') shift = 30, end++;
    if (*end == 'i' && shift) end++;
    if (*end == 'B' || *end == 'b') end++;
    if (*end != 0 || v > (~0ULL >> shift)) return -1;
    *out = (uint64_t) v << shift;
    return 0;
}

unsigned
app_cpu_count(void)
{
#if defined(_WIN32)
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwNumberOfProcessors > 0 ? (unsigned) si.dwNumberOfProcessors : 1u;
#else
#    if defined(__linux__)
    cpu_set_t set; /* honours taskset, cgroups and batch-system CPU binding */
    if (sched_getaffinity(0, sizeof set, &set) == 0 && CPU_COUNT(&set) > 0) return (unsigned) CPU_COUNT(&set);
#    endif
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (unsigned) n : 1u;
#endif
}

int
app_equal_ct(const uint8_t *a, const uint8_t *b, size_t n)
{
    volatile uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t) (a[i] ^ b[i]);
    return d == 0;
}

void
app_wipe(void *p, size_t n)
{
    volatile uint8_t *v = (volatile uint8_t *) p;
    while (n--) *v++ = 0;
}

void
app_print_hex(FILE *f, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) fprintf(f, "%02x", p[i]);
}

FILE *
app_open_input(const char *path)
{
    if (strcmp(path, "-") == 0) {
#if defined(_WIN32)
        _setmode(_fileno(stdin), _O_BINARY);
#endif
        return stdin;
    }
    FILE *f = fopen(path, "rb");
    if (f == NULL) fprintf(stderr, "error: %s: %s\n", path, strerror(errno));
    return f;
}

int
app_output_open(app_output *o, const char *path, int force)
{
    memset(o, 0, sizeof *o);
    if (strcmp(path, "-") == 0) {
#if defined(_WIN32)
        _setmode(_fileno(stdout), _O_BINARY);
#endif
        o->f = stdout;
        return 0;
    }
    if (!force) {
        FILE *e = fopen(path, "rb");
        if (e != NULL) {
            fclose(e);
            fprintf(stderr, "error: %s exists (use -f to overwrite)\n", path);
            return -1;
        }
    }
    size_t len = strlen(path);
    o->path    = malloc(len + 1);
    o->tmp     = malloc(len + 8);
    if (o->path == NULL || o->tmp == NULL) {
        free(o->path);
        free(o->tmp);
        o->path = o->tmp = NULL;
        fprintf(stderr, "error: out of memory\n");
        return -1;
    }
    memcpy(o->path, path, len + 1);
    memcpy(o->tmp, path, len);
#if defined(_WIN32)
    memcpy(o->tmp + len, ".partXX", 8);
    o->f = fopen(o->tmp, "wb");
#else
    memcpy(o->tmp + len, ".XXXXXX", 8);
    int fd = mkstemp(o->tmp); /* same directory, mode 0600 */
    o->f   = fd < 0 ? NULL : fdopen(fd, "wb");
    if (fd >= 0 && o->f == NULL) {
        close(fd);
        remove(o->tmp);
    }
#endif
    if (o->f == NULL) {
        fprintf(stderr, "error: cannot create a file next to %s: %s\n", path, strerror(errno));
        free(o->path);
        free(o->tmp);
        o->path = o->tmp = NULL;
        return -1;
    }
    return 0;
}

int
app_output_commit(app_output *o)
{
    int rc = 0;
    if (o->path == NULL) {
        rc = fflush(o->f) == 0 && !ferror(o->f) ? 0 : -1;
        if (rc != 0) fprintf(stderr, "error: writing standard output failed\n");
        o->f = NULL;
        return rc;
    }
    if (fclose(o->f) != 0) rc = -1;
    o->f = NULL;
#if defined(_WIN32)
    if (rc == 0 && !MoveFileExA(o->tmp, o->path, MOVEFILE_REPLACE_EXISTING)) rc = -1;
#else
    if (rc == 0 && rename(o->tmp, o->path) != 0) rc = -1;
#endif
    if (rc != 0) {
        fprintf(stderr, "error: %s: %s\n", o->path, strerror(errno));
        remove(o->tmp);
    }
    free(o->path);
    free(o->tmp);
    o->path = o->tmp = NULL;
    return rc;
}

void
app_output_abort(app_output *o)
{
    if (o->path == NULL) {
        if (o->f != NULL) fflush(o->f);
        o->f = NULL;
        return;
    }
    if (o->f != NULL) fclose(o->f);
    remove(o->tmp);
    free(o->path);
    free(o->tmp);
    o->path = o->tmp = NULL;
    o->f = NULL;
}
