// Runs one ML-KEM-768 operation of SUPERCOP's crypto_kem in a loop, so
// that bench/mlkem-profile.sh can count and sample it under perf. The
// script links this file beside one adapter of bench/supercop/, chapulin's
// or mlkem-native's, over the declarations of bench/supercop/stand-in. It
// prints the operation, the count and the nanoseconds of the whole loop.
// The script divides: INV-23 holds every file of ML-KEM to no division.
//
// Usage: mlkem_profile keygen|encaps|decaps <count>
//
// Each key pair draws new bytes, so the matrix and the rejection sampler
// change from one key generation to the next. The encapsulations run under
// one key, and the decapsulations open one ciphertext.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "crypto_declassify.h"
#include "crypto_kem.h"
#include "randombytes.h"

#define NS_PER_SECOND 1000000000ULL
#define COUNT_MAX 100000000UL
#define LCG_MULTIPLIER 6364136223846793005ULL
#define LCG_INCREMENT 1442695040888963407ULL
#define TOP_BYTE_SHIFT 56

static uint64_t random_state = 0x0123456789abcdefULL;

// SUPERCOP's randombytes, from a 64-bit linear congruential generator:
// a benchmark needs bytes that change, not bytes that are secret.
void randombytes(unsigned char *out, unsigned long long out_len) {
    for (unsigned long long i = 0; i < out_len; i++) {
        random_state = random_state * LCG_MULTIPLIER + LCG_INCREMENT;
        out[i] = (unsigned char)(random_state >> TOP_BYTE_SHIFT);
    }
}

// SUPERCOP's crypto_declassify, which marks bytes public under TIMECOP
// alone. chapulin's adapter calls it.
void crypto_declassify(const void *bytes, unsigned long long bytes_len) {
    (void)bytes;
    (void)bytes_len;
}

static unsigned char public_key[CRYPTO_PUBLICKEYBYTES];
static unsigned char secret_key[CRYPTO_SECRETKEYBYTES];
static unsigned char ciphertext[CRYPTO_CIPHERTEXTBYTES];
static unsigned char shared_secret[CRYPTO_BYTES];

static uint64_t now_ns(void) {
    struct timespec now;
    (void)clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * NS_PER_SECOND + (uint64_t)now.tv_nsec;
}

enum operation { OP_KEYGEN, OP_ENCAPS, OP_DECAPS };

// Runs the operation count times and returns 0, or -1 when a call fails.
static int run(enum operation op, unsigned long count) {
    int rc = 0;
    for (unsigned long i = 0; i < count; i++) {
        switch (op) {
        case OP_KEYGEN:
            rc |= crypto_kem_keypair(public_key, secret_key);
            break;
        case OP_ENCAPS:
            rc |= crypto_kem_enc(ciphertext, shared_secret, public_key);
            break;
        case OP_DECAPS:
            rc |= crypto_kem_dec(shared_secret, ciphertext, secret_key);
            break;
        }
    }
    return rc == 0 ? 0 : -1;
}

static int parse_operation(const char *name, enum operation *op) {
    if (strcmp(name, "keygen") == 0) {
        *op = OP_KEYGEN;
    } else if (strcmp(name, "encaps") == 0) {
        *op = OP_ENCAPS;
    } else if (strcmp(name, "decaps") == 0) {
        *op = OP_DECAPS;
    } else {
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    enum operation op;
    if (argc != 3 || parse_operation(argv[1], &op) != 0) {
        (void)fprintf(stderr, "usage: mlkem_profile keygen|encaps|decaps <count>\n");
        return 2;
    }
    char *end = NULL;
    unsigned long count = strtoul(argv[2], &end, 10);
    if (end == argv[2] || *end != '\0' || count == 0 || count > COUNT_MAX) {
        (void)fprintf(stderr, "mlkem_profile: the count must be 1 to %lu\n", COUNT_MAX);
        return 2;
    }
    // The key and the ciphertext that the encapsulations and the
    // decapsulations read.
    if (crypto_kem_keypair(public_key, secret_key) != 0 ||
        crypto_kem_enc(ciphertext, shared_secret, public_key) != 0) {
        (void)fprintf(stderr, "mlkem_profile: the setup failed\n");
        return 1;
    }
    uint64_t start = now_ns();
    if (run(op, count) != 0) {
        (void)fprintf(stderr, "mlkem_profile: %s failed\n", argv[1]);
        return 1;
    }
    uint64_t elapsed = now_ns() - start;
    printf("%s %lu %llu\n", argv[1], count, (unsigned long long)elapsed);
    return 0;
}
