// What a program reads of a key by name: the name of its type, whether a
// name is one of its type's, an ECDSA key's curve, and the digest that a
// signature under it takes. Contracts in openssl/evp.h.
//
// Each answer follows from the key's kind (evp_pkey.h). OpenSSL 3.6.5 and
// 4.0.3 give each text here.
#include <string.h>
#include <strings.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>

#include "error_queue.h"
#include "evp_pkey.h"

// The most names OpenSSL has for one type of key.
#define TYPE_NAMES_MAX 4
// What EVP_PKEY_get_default_digest_name returns for a digest the program
// may replace, and for one it may not.
#define DIGEST_ADVISORY 1
#define DIGEST_MANDATORY 2

typedef struct {
    // The names of the key's type: the one EVP_PKEY_get0_type_name gives
    // first, and its identifier in numbers among the others. NULL after
    // the last.
    const char *type_names[TYPE_NAMES_MAX];
    // The name of an ECDSA key's curve, and NULL for any other key.
    const char *group;
    // DIGEST_ADVISORY with SHA-256, or DIGEST_MANDATORY with no digest.
    int digest_rule;
} kind_names;

#define EC_TYPE_NAMES {"EC", "id-ecPublicKey", "1.2.840.10045.2.1", NULL}

static const kind_names rsa_names = {
    {"RSA", "rsaEncryption", "1.2.840.113549.1.1.1", NULL},
    NULL, DIGEST_ADVISORY
};
static const kind_names p256_names = {EC_TYPE_NAMES, "prime256v1", DIGEST_ADVISORY};
static const kind_names p384_names = {EC_TYPE_NAMES, "secp384r1", DIGEST_ADVISORY};
static const kind_names p521_names = {EC_TYPE_NAMES, "secp521r1", DIGEST_ADVISORY};
static const kind_names ed25519_names = {
    {"ED25519", "1.3.101.112", NULL},
    NULL, DIGEST_MANDATORY
};
static const kind_names mldsa87_names = {
    {"ML-DSA-87", "MLDSA87", "id-ml-dsa-87", "2.16.840.1.101.3.4.3.19"},
    NULL, DIGEST_MANDATORY
};

// The names of pkey's kind, or NULL for a NULL pkey and a key of no kind.
static const kind_names *names_of(const EVP_PKEY *pkey) {
    if (pkey == NULL) {
        return NULL;
    }
    switch (pkey->kind) {
    case EVP_PKEY_KIND_RSA:
        return &rsa_names;
    case EVP_PKEY_KIND_ECDSA_P256:
        return &p256_names;
    case EVP_PKEY_KIND_ECDSA_P384:
        return &p384_names;
    case EVP_PKEY_KIND_ECDSA_P521:
        return &p521_names;
    case EVP_PKEY_KIND_ED25519:
        return &ed25519_names;
    case EVP_PKEY_KIND_MLDSA87:
        return &mldsa87_names;
    default:
        return NULL;
    }
}

const char *EVP_PKEY_get0_type_name(const EVP_PKEY *key) {
    const kind_names *names = names_of(key);
    return names != NULL ? names->type_names[0] : NULL;
}

int EVP_PKEY_is_a(const EVP_PKEY *pkey, const char *name) {
    const kind_names *names = names_of(pkey);
    if (names == NULL || name == NULL) {
        return 0;
    }
    for (size_t i = 0; i < TYPE_NAMES_MAX && names->type_names[i] != NULL; i++) {
        if (strcasecmp(name, names->type_names[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

int EVP_PKEY_get_group_name(const EVP_PKEY *pkey, char *name, size_t name_sz, size_t *gname_len) {
    if (pkey == NULL) {
        ERRQ_PUT(ERR_LIB_EVP, EVP_R_INVALID_KEY, NULL);
        return 0;
    }
    const kind_names *names = names_of(pkey);
    if (names == NULL || names->group == NULL) {
        return 0; // a key with no curve, for which OpenSSL queues nothing
    }
    size_t len = strlen(names->group);
    if (name != NULL) {
        if (name_sz <= len) {
            ERRQ_PUT(ERR_LIB_EVP, ERR_R_PASSED_INVALID_ARGUMENT,
                     "the buffer does not hold the curve's name and its terminator");
            return 0;
        }
        memcpy(name, names->group, len + 1);
    }
    if (gname_len != NULL) {
        *gname_len = len;
    }
    return 1;
}

int EVP_PKEY_get_default_digest_name(EVP_PKEY *pkey, char *mdname, size_t mdname_sz) {
    const kind_names *names = names_of(pkey);
    if (names == NULL) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return 0;
    }
    const char *digest = names->digest_rule == DIGEST_MANDATORY ? SN_undef : SN_sha256;
    if (mdname != NULL && mdname_sz != 0) {
        // As much of the name as the buffer holds before its terminator.
        size_t len = strlen(digest);
        size_t kept = len < mdname_sz ? len : mdname_sz - 1;
        memcpy(mdname, digest, kept);
        mdname[kept] = '\0';
    }
    return names->digest_rule;
}
