// Runs one ML-DSA-87 operation of SUPERCOP's crypto_sign in a loop, so
// that bench/mlkem-profile.sh can count and sample it under perf when
// PROFILE_PRIMITIVE names mldsa87. The script links this file beside one
// adapter of bench/supercop/, chapulin's or mldsa-native's, over the
// declarations of bench/supercop/stand-in. It prints the operation, the
// count and the nanoseconds of the whole loop.
//
// Usage: mldsa_profile keygen|sign|verify <count>
//
// Each key pair draws a new seed, so the matrix A and the rejection
// samplers change from one key generation to the next. The signatures and
// the verifications take KEY_COUNT keys in turn, each with its own
// message, so the branch predictor does not learn one key's samplers.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "crypto_declassify.h"
#include "crypto_sign.h"
#include "randombytes.h"

#define NS_PER_SECOND 1000000000ULL
#define COUNT_MAX 100000000UL
#define LCG_MULTIPLIER 6364136223846793005ULL
#define LCG_INCREMENT 1442695040888963407ULL
#define TOP_BYTE_SHIFT 56
// The keys that the signatures and the verifications take in turn. chapulin's
// adapter keeps the public keys of its last 32 key pairs, and signs only with
// a secret key whose public key it kept. A power of two, so a mask picks the
// key.
#define KEY_COUNT 16U
// The bytes of each message, as SUPERCOP's measure program signs short ones.
#define MESSAGE_LEN 59U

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

_Static_assert((KEY_COUNT & (KEY_COUNT - 1U)) == 0, "KEY_COUNT is a power of two");

static unsigned char public_key[KEY_COUNT][CRYPTO_PUBLICKEYBYTES];
static unsigned char secret_key[KEY_COUNT][CRYPTO_SECRETKEYBYTES];
static unsigned char message[KEY_COUNT][MESSAGE_LEN];
static unsigned char signed_message[KEY_COUNT][CRYPTO_BYTES + MESSAGE_LEN];
static unsigned long long signed_message_len[KEY_COUNT];
static unsigned char opened[CRYPTO_BYTES + MESSAGE_LEN];

static uint64_t now_ns(void) {
    struct timespec now;
    (void)clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * NS_PER_SECOND + (uint64_t)now.tv_nsec;
}

enum operation { OP_KEYGEN, OP_SIGN, OP_VERIFY };

// One operation on key slot key. Returns 0, or nonzero when the call fails.
static int run_one(enum operation op, unsigned key) {
    unsigned long long opened_len = 0;
    switch (op) {
    case OP_KEYGEN:
        return crypto_sign_keypair(public_key[key], secret_key[key]);
    case OP_SIGN:
        return crypto_sign(signed_message[key], &signed_message_len[key], message[key], MESSAGE_LEN,
                           secret_key[key]);
    case OP_VERIFY:
        return crypto_sign_open(opened, &opened_len, signed_message[key], signed_message_len[key],
                                public_key[key]);
    }
    return -1;
}

// Runs the operation count times and returns 0, or -1 when a call fails.
static int run(enum operation op, unsigned long count) {
    int rc = 0;
    for (unsigned long i = 0; i < count; i++) {
        rc |= run_one(op, (unsigned)i & (KEY_COUNT - 1U));
    }
    return rc == 0 ? 0 : -1;
}

static int parse_operation(const char *name, enum operation *op) {
    if (strcmp(name, "keygen") == 0) {
        *op = OP_KEYGEN;
    } else if (strcmp(name, "sign") == 0) {
        *op = OP_SIGN;
    } else if (strcmp(name, "verify") == 0) {
        *op = OP_VERIFY;
    } else {
        return -1;
    }
    return 0;
}

// The keys, the messages and the signed messages that the signatures and the
// verifications read. Returns 0, or -1 when a call fails.
static int set_up(void) {
    for (unsigned key = 0; key < KEY_COUNT; key++) {
        randombytes(message[key], MESSAGE_LEN);
        if (crypto_sign_keypair(public_key[key], secret_key[key]) != 0 ||
            crypto_sign(signed_message[key], &signed_message_len[key], message[key], MESSAGE_LEN,
                        secret_key[key]) != 0) {
            return -1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    enum operation op;
    if (argc != 3 || parse_operation(argv[1], &op) != 0) {
        (void)fprintf(stderr, "usage: mldsa_profile keygen|sign|verify <count>\n");
        return 2;
    }
    char *end = NULL;
    unsigned long count = strtoul(argv[2], &end, 10);
    if (end == argv[2] || *end != '\0' || count == 0 || count > COUNT_MAX) {
        (void)fprintf(stderr, "mldsa_profile: the count must be 1 to %lu\n", COUNT_MAX);
        return 2;
    }
    if (set_up() != 0) {
        (void)fprintf(stderr, "mldsa_profile: the setup failed\n");
        return 1;
    }
    uint64_t start = now_ns();
    if (run(op, count) != 0) {
        (void)fprintf(stderr, "mldsa_profile: %s failed\n", argv[1]);
        return 1;
    }
    uint64_t elapsed = now_ns() - start;
    printf("%s %lu %llu\n", argv[1], count, (unsigned long long)elapsed);
    return 0;
}
