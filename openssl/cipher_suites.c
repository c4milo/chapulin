// Contract in cipher_suites.h and openssl/ssl.h.
#include "cipher_suites.h"

#include <string.h>

#include <openssl/ssl.h>

struct ssl_cipher_st {
    uint16_t code_point;
    int key_bits;
    const char *name;
};

static const SSL_CIPHER ciphers[SUITE_LIST_MAX] = {
    {CH_TLS_AES_256_GCM_SHA384,       256, TLS1_3_RFC_AES_256_GCM_SHA384      },
    {CH_TLS_AES_128_GCM_SHA256,       128, TLS1_3_RFC_AES_128_GCM_SHA256      },
    {CH_TLS_CHACHA20_POLY1305_SHA256, 256, TLS1_3_RFC_CHACHA20_POLY1305_SHA256},
};

const SSL_CIPHER *suite_cipher(uint16_t code_point) {
    for (size_t i = 0; i < SUITE_LIST_MAX; i++) {
        if (ciphers[i].code_point == code_point) {
            return &ciphers[i];
        }
    }
    return NULL;
}

// The cipher whose name is the name_len bytes at name, or NULL.
static const SSL_CIPHER *cipher_named(const char *name, size_t name_len) {
    for (size_t i = 0; i < SUITE_LIST_MAX; i++) {
        if (strlen(ciphers[i].name) == name_len && memcmp(ciphers[i].name, name, name_len) == 0) {
            return &ciphers[i];
        }
    }
    return NULL;
}

static int list_holds(const suite_list *list, uint16_t code_point) {
    for (size_t i = 0; i < list->count; i++) {
        if (list->suites[i] == code_point) {
            return 1;
        }
    }
    return 0;
}

int suite_list_parse(suite_list *list, const char *str) {
    suite_list parsed = {{0}, 0};
    if (str == NULL || *str == '\0') {
        return 0;
    }
    while (*str != '\0') {
        size_t name_len = strcspn(str, ":");
        const SSL_CIPHER *cipher = cipher_named(str, name_len);
        if (cipher == NULL || list_holds(&parsed, cipher->code_point)) {
            return 0;
        }
        parsed.suites[parsed.count++] = cipher->code_point;
        str += name_len;
        if (*str == ':') {
            str++;
            if (*str == '\0') {
                return 0; // a ':' with no name after it
            }
        }
    }
    *list = parsed;
    return 1;
}

const char *SSL_CIPHER_get_name(const SSL_CIPHER *c) {
    return c != NULL ? c->name : "(NONE)";
}

const char *SSL_CIPHER_standard_name(const SSL_CIPHER *c) {
    return c != NULL ? c->name : "(NONE)";
}

const char *SSL_CIPHER_get_version(const SSL_CIPHER *c) {
    return c != NULL ? "TLSv1.3" : "(NONE)";
}

int SSL_CIPHER_get_bits(const SSL_CIPHER *c, int *alg_bits) {
    int bits = c != NULL ? c->key_bits : 0;
    if (alg_bits != NULL) {
        *alg_bits = bits;
    }
    return bits;
}

uint16_t SSL_CIPHER_get_protocol_id(const SSL_CIPHER *c) {
    return c != NULL ? c->code_point : 0;
}

// OpenSSL's id of a TLS cipher: 0x0300 above the two bytes of the code point.
uint32_t SSL_CIPHER_get_id(const SSL_CIPHER *c) {
    return c != NULL ? UINT32_C(0x03000000) | c->code_point : 0;
}
