/*
 * HiAE-MAC: the HiAE MAC of a file or of standard input (HiAE_mac: the data is the associated
 * data of an empty message), printed as hex, or checked against an expected tag.
 */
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

#define BUF_SIZE (1u << 20)

static void
usage(FILE *f, const char *prog)
{
    fprintf(f,
            "usage: %s [options] <file|->\n"
            "\n"
            "  -K, --key-file FILE  key: 32 raw bytes or 64 hex digits\n"
            "  -k, --key HEX        key as 64 hex digits (visible to other users in ps)\n"
            "  -n, --nonce HEX      nonce, 32 hex digits (required; use a key/nonce pair for one\n"
            "                       message only)\n"
            "      --verify TAG     compare with TAG (32 hex digits) in constant time: prints OK or\n"
            "                       FAILED and exits with 0 or 1\n"
            "  -q, --quiet          no statistics on standard error\n"
            "      --impl NAME      use this HiAE implementation (e.g. AES-NI, ARM NEON, Software)\n"
            "\n"
            "Prints \"<tag>  <file>\". The tag equals HiAE_mac(key, nonce, data).\n",
            prog);
}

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
    const char *key_hex = NULL, *key_file = NULL, *nonce_hex = NULL, *verify_hex = NULL, *impl = NULL;
    const char *path = NULL;
    int         quiet = 0;
    for (int i = 1; i < argc; i++) {
        const char *v;
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(stdout, prog);
            return 0;
        }
        if ((v = opt_value(argc, argv, &i, "-k", "--key")) != NULL) key_hex = v;
        else if ((v = opt_value(argc, argv, &i, "-K", "--key-file")) != NULL) key_file = v;
        else if ((v = opt_value(argc, argv, &i, "-n", "--nonce")) != NULL) nonce_hex = v;
        else if ((v = opt_value(argc, argv, &i, NULL, "--verify")) != NULL) verify_hex = v;
        else if ((v = opt_value(argc, argv, &i, NULL, "--impl")) != NULL) impl = v;
        else if (strcmp(argv[i], "-q") == 0 || strcmp(argv[i], "--quiet") == 0) quiet = 1;
        else if (argv[i][0] == '-' && argv[i][1] != 0) {
            fprintf(stderr, "error: unknown option %s\n", argv[i]);
            return 2;
        } else if (path == NULL) path = argv[i];
        else {
            usage(stderr, prog);
            return 2;
        }
    }
    if (path == NULL || nonce_hex == NULL || (key_hex == NULL) == (key_file == NULL)) {
        if (path != NULL && nonce_hex == NULL) fprintf(stderr, "error: --nonce is required\n");
        else if (path != NULL) fprintf(stderr, "error: give the key with exactly one of -K/--key-file and -k/--key\n");
        else usage(stderr, prog);
        return 2;
    }
    uint8_t nonce[HIAE_NONCEBYTES], expected[HIAE_MACBYTES], key[32], tag[HIAE_MACBYTES];
    if (app_parse_hex(nonce_hex, nonce, sizeof nonce) != 0) {
        fprintf(stderr, "error: --nonce must be 32 hex digits\n");
        return 2;
    }
    if (verify_hex != NULL && app_parse_hex(verify_hex, expected, sizeof expected) != 0) {
        fprintf(stderr, "error: --verify takes a tag of 32 hex digits\n");
        return 2;
    }
    if (impl != NULL && HiAE_force_implementation(impl) != 0) {
        fprintf(stderr, "error: implementation %s is not available on this CPU or build\n", impl);
        return 2;
    }
    if (app_load_key(key_hex, key_file, key) != 0) return 2;

    int      rc  = 1;
    uint8_t *buf = malloc(BUF_SIZE);
    FILE    *in  = buf != NULL ? app_open_input(path) : NULL;
    if (buf == NULL) fprintf(stderr, "error: out of memory\n");
    if (in != NULL) {
        HiAE_stream_state_t st;
        uint64_t            total = 0;
        double              t0    = app_now();
        HiAE_stream_init(&st, key, nonce);
        size_t n;
        while ((n = fread(buf, 1, BUF_SIZE, in)) > 0) {
            HiAE_stream_absorb(&st, buf, n);
            total += n;
        }
        if (ferror(in)) {
            fprintf(stderr, "error: %s: read failed: %s\n", path, strerror(errno));
        } else {
            HiAE_stream_finalize(&st, tag);
            double dt = app_now() - t0;
            if (verify_hex != NULL) {
                int ok = app_equal_ct(tag, expected, sizeof tag);
                printf("%s: %s\n", path, ok ? "OK" : "FAILED");
                rc = ok ? 0 : 1;
            } else {
                app_print_hex(stdout, tag, sizeof tag);
                printf("  %s\n", path);
                rc = 0;
            }
            if (fflush(stdout) != 0) rc = 1;
            if (!quiet)
                fprintf(stderr, "MAC of %llu bytes in %.3f s: %.2f GB/s (%s)\n", (unsigned long long) total, dt,
                        dt > 0 ? (double) total / dt / 1e9 : 0.0, HiAE_get_implementation_name());
        }
        app_wipe(&st, sizeof st);
        if (in != stdin) fclose(in);
    }
    free(buf);
    app_wipe(key, sizeof key);
    return rc;
}
