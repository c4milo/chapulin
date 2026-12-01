// The library's start, its version, and the one call chapulin's object
// imports. Contract in openssl/crypto.h and openssl/ssl.h.
#include <stdio.h>
#include <stdlib.h>

#include <openssl/crypto.h>
#include <openssl/ssl.h>

#include "chapulin_object.h"

int OPENSSL_init_crypto(uint64_t opts, const OPENSSL_INIT_SETTINGS *settings) {
    (void)opts;
    (void)settings;
    return 1;
}

int OPENSSL_init_ssl(uint64_t opts, const OPENSSL_INIT_SETTINGS *settings) {
    (void)opts;
    (void)settings;
    return 1;
}

void OPENSSL_cleanup(void) {
}

const char *OpenSSL_version(int type) {
    switch (type) {
    case OPENSSL_VERSION:
        return OPENSSL_VERSION_TEXT;
    case OPENSSL_VERSION_STRING:
        return OPENSSL_VERSION_STR;
    case OPENSSL_FULL_VERSION_STRING:
        return OPENSSL_FULL_VERSION_STR;
    default:
        return "not available";
    }
}

unsigned long OpenSSL_version_num(void) {
    return OPENSSL_VERSION_NUMBER;
}

unsigned int OPENSSL_version_major(void) {
    return OPENSSL_VERSION_MAJOR;
}

unsigned int OPENSSL_version_minor(void) {
    return OPENSSL_VERSION_MINOR;
}

unsigned int OPENSSL_version_patch(void) {
    return OPENSSL_VERSION_PATCH;
}

// chapulin's assertions guard its own invariants, and an image defines
// what a failed one does (ch_assert.h). A program that linked the layer
// stops: its session's state can no longer be trusted.
void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "chapulin: assertion failed: %s (%s:%d)\n", cond, file, line);
    abort();
}
