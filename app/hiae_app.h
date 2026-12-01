/*
 * Helpers shared by the HiAE command-line tools (app/HiAE-File-AEAD.c, app/HiAE-MAC.c):
 * key and hex parsing, random bytes, wall-clock time, sizes, constant-time comparison and
 * output files that only appear under their name once they are complete.
 */
#ifndef HIAE_APP_H
#define HIAE_APP_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* Exactly 2*n hex digits into out[0..n). Returns 0, or -1 on any other input. */
int app_parse_hex(const char *s, uint8_t *out, size_t n);

/* The 32-byte key from a hex string or from a key file (32 raw bytes, or 64 hex digits with
 * optional surrounding white space). Exactly one of hex and path is non-NULL. Prints the reason
 * and returns -1 on failure. */
int app_load_key(const char *hex, const char *path, uint8_t key[32]);

/* Writes a new key file (64 hex digits and a newline, mode 0600); fails if the file exists. */
int app_write_key_file(const char *path, const uint8_t key[32]);

/* n bytes from the operating system's random number generator. Returns 0 or -1. */
int app_random(uint8_t *buf, size_t n);

/* Seconds on a monotonic clock. */
double app_now(void);

/* "1048576", "1024K", "1M", "1G" (binary multiples). Returns 0 or -1. */
int app_parse_size(const char *s, uint64_t *out);

/* Number of online logical CPUs (at least 1). */
unsigned app_cpu_count(void);

/* 1 if equal, 0 otherwise, in time independent of the contents. */
int app_equal_ct(const uint8_t *a, const uint8_t *b, size_t n);

/* Clears memory that held key material. */
void app_wipe(void *p, size_t n);

void app_print_hex(FILE *f, const uint8_t *p, size_t n);

/* Input: a path, or "-" for standard input (binary mode). */
FILE *app_open_input(const char *path);

/* Output: "-" writes to standard output; a path is written to a temporary file in the same
 * directory and renamed onto the path by app_output_commit(), so a failed run never leaves a
 * partial or unauthenticated file under that name. Without force an existing path is an
 * error. */
typedef struct {
    FILE *f;
    char *path; /* NULL for standard output */
    char *tmp;
} app_output;

int  app_output_open(app_output *o, const char *path, int force);
int  app_output_commit(app_output *o);
void app_output_abort(app_output *o);

#endif
