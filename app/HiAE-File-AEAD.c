#include "HiAE.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <stdint.h>

size_t encrypt_file(const char* input_file, const char* output_file, const uint8_t* key, const uint8_t* iv, size_t buffer_size) {
    FILE* in = fopen(input_file, "rb");
    if (in == NULL) {
        printf("Error: Could not open input file\n");
        return 0;
    }
    FILE* out = fopen(output_file, "wb");
    if (out == NULL) {
        printf("Error: Could not open output file\n");
        fclose(in);
        return 0;
    }

    if (buffer_size % 16 != 0) {
        printf("Error: Buffer size must be a multiple of 16\n");
        fclose(in);
        fclose(out);
        return 0;
    }

    uint8_t* buffer = (uint8_t*)malloc(buffer_size);
    if (buffer == NULL) {
        printf("Error: Could not allocate buffer\n");
        fclose(in);
        fclose(out);
        return 0;
    }

    uint8_t* cipher = (uint8_t*)malloc(buffer_size);
    if (cipher == NULL) {
        printf("Error: Could not allocate cipher buffer\n");
        free(buffer);
        fclose(in);
        fclose(out);
        return 0;
    }

    uint8_t* tag = (uint8_t*)malloc(16);

    HiAE_stream_state_t state;
    HiAE_stream_init(&state, key, iv);
    fseek(in, 0, SEEK_END);
    size_t total_size = ftell(in);
    fseek(in, 0, SEEK_SET);
    fseek(out, 0, SEEK_SET);
    size_t read_size = 0;
    while (read_size < total_size) {
        size_t read = fread(buffer, 1, buffer_size, in);
        read_size += read;
        if (read_size > total_size) {
            read -= read_size - total_size;
            //pad to 16x bytes
        }
        HiAE_stream_encrypt(&state, cipher, buffer, read);
        fwrite(cipher, 1, read, out);
    }

    HiAE_stream_finalize(&state, tag);
    fwrite(tag, 1, 16, out);

    free(buffer);
    free(cipher);
    free(tag);
    fclose(in);
    fclose(out);

    return total_size;
}

static int decrypt_file(const char *input_file, const char *output_file,
                        const uint8_t *key, const uint8_t *iv, size_t buffer_size,
                        size_t *plain_size) {
    FILE *in = fopen(input_file, "rb");
    if (!in) {
        perror(input_file);
        return -1;
    }
    FILE *staged = tmpfile();
    FILE *out = NULL;
    uint8_t *block = malloc(buffer_size);
    uint8_t tag[HIAE_MACBYTES];
    HiAE_stream_state_t state;
    int rc = -1;

    if (!staged || !block || fseek(in, -(long)sizeof(tag), SEEK_END)) goto done;
    long length = ftell(in);
    if (length < 0 || fread(tag, 1, sizeof(tag), in) != sizeof(tag) ||
        fseek(in, 0, SEEK_SET)) goto done;
    size_t remaining = (size_t)length;
    HiAE_stream_init(&state, key, iv);
    while (remaining) {
        size_t n = remaining < buffer_size ? remaining : buffer_size;
        if (fread(block, 1, n, in) != n) goto done;
        HiAE_stream_decrypt(&state, block, block, n);
        if (fwrite(block, 1, n, staged) != n) goto done;
        remaining -= n;
    }
    if (HiAE_stream_verify(&state, tag) != 0) {
        fprintf(stderr, "Tag mismatch\n");
        goto done;
    }
    if (fseek(staged, 0, SEEK_SET)) goto done;
    out = fopen(output_file, "wb");
    if (!out) goto done;
    size_t n;
    while ((n = fread(block, 1, buffer_size, staged)) > 0) {
        if (fwrite(block, 1, n, out) != n) goto done;
    }
    if (ferror(staged)) goto done;
    *plain_size = (size_t)length;
    rc = 0;
done:
    if (out && fclose(out)) rc = -1;
    if (staged) fclose(staged);
    fclose(in);
    free(block);
    return rc;
}

int main(int argc, char** argv) {
    if (argc < 6) {
        printf("Usage: %s <encrypt/decrypt> <input_file> <output_file> <key> <iv> [buffer_size (MB)]\n", argv[0]);
        return 1;
    }

    // check key and iv length
    if (strlen(argv[4]) > 64) {
        printf("Error: Key must be in 32 characters\n");
        return 1;
    }
    if (strlen(argv[5]) > 32) {
        printf("Error: IV must be in 16 characters\n");
        return 1;
    }

    uint8_t key[32];
    uint8_t iv[16];
    memset(key, 0, 32);
    memset(iv, 0, 16);
    //str to hex
    for (size_t i = 0; i < strlen(argv[4]); i += 2) {
        sscanf(argv[4] + i, "%2hhx", &key[i / 2]);
    }
    for (size_t i = 0; i < strlen(argv[5]); i += 2) {
        sscanf(argv[5] + i, "%2hhx", &iv[i / 2]);
    }
    size_t buffer_size = 4 * 1024 * 1024; // default buffer size is 4MB

    if (argc > 6) {
        size_t buffer_size_temp = atoi(argv[6]);
        if (buffer_size_temp < 1) {
            printf("Error: Buffer size must be greater than 0\n");
            return 1;
        }
        buffer_size = buffer_size_temp * 1024 * 1024; // convert MB to bytes
    }

    printf("KEY = ");
    for (int i = 0; i < 32; i++) {
        printf("%02x", key[i]);
    }
    printf("\nIV = ");
    for (int i = 0; i < 16; i++) {
        printf("%02x", iv[i]);
    }
    printf("\n");

    if (strcmp(argv[1], "encrypt") == 0) {
        clock_t start = clock();
        size_t file_size = encrypt_file(argv[2], argv[3], key, iv, buffer_size);
        clock_t end = clock();
        printf("Encrypted %s to %s (%lu bytes) in %f seconds\n", argv[2], argv[3], file_size, (double)(end - start) / CLOCKS_PER_SEC);
        double speed = (double)file_size / (1024 * 1024 * 1024) / ((double)(end - start) / CLOCKS_PER_SEC);
        printf("Speed: %f GB/s\n", speed);
    } else if (strcmp(argv[1], "decrypt") == 0) {
        clock_t start = clock();
        size_t file_size;
        if (decrypt_file(argv[2], argv[3], key, iv, buffer_size, &file_size)) {
            fprintf(stderr, "Decryption failed\n");
            return 1;
        }
        puts("Authorization Passed.");
        clock_t end = clock();
        printf("Decrypted %s to %s (%lu bytes) in %f seconds\n", argv[2], argv[3], file_size, (double)(end - start) / CLOCKS_PER_SEC);
        double speed = (double)file_size / (1024 * 1024 * 1024) / ((double)(end - start) / CLOCKS_PER_SEC);
        printf("Speed: %f GB/s\n", speed);
    } else {
        printf("Usage: %s <encrypt/decrypt> <input_file> <output_file> <key> <iv> [buffer_size]\n", argv[0]);
        return 1;
    }

    return 0;
}
