// Contract in own_identity.h.
#include "own_identity.h"

#include <string.h>

#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>

#include "error_queue.h"
#include "host_system.h"
#include "key_security.h"
#include "pem_write.h"
#include "x509_object.h"

// The most certificates a chain holds: ch_identity's chain_count is one byte.
#define CHAIN_COUNT_MAX 255

static void chain_free(identity_chain *chain) {
    OPENSSL_free(chain->der);
    OPENSSL_free(chain->certificates);
    X509_free(chain->leaf);
    chain->der = NULL;
    chain->certificates = NULL;
    chain->leaf = NULL;
    chain->count = 0;
}

// Moves the chain that waits into slot, in place of the chain there.
static void chain_take(identity_chain *slot, identity_chain *waiting) {
    chain_free(slot);
    *slot = *waiting;
    waiting->der = NULL;
    waiting->certificates = NULL;
    waiting->leaf = NULL;
    waiting->count = 0;
}

int own_identity_load_chain(own_identity *identity, const char *path) {
    uint8_t *pem = NULL;
    size_t pem_len = 0;
    if (!host_read_file(path, &pem, &pem_len)) {
        return 0;
    }
    identity_chain chain = {NULL, NULL, NULL, 0};
    size_t der_len = pem_len / 4 * 3 + 3; // holds the DER of any file (pem_files.h)
    chain.der = OPENSSL_malloc(der_len);
    chain.certificates = OPENSSL_malloc(CHAIN_COUNT_MAX * sizeof *chain.certificates);
    int decoded = chain.der != NULL && chain.certificates != NULL &&
                  ch_chain_from_pem(pem, pem_len, chain.der, der_len, chain.certificates,
                                    CHAIN_COUNT_MAX, &chain.count) == CH_OK;
    OPENSSL_free(pem);
    if (!decoded) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_PEM_LIB, "the file is not a PEM chain of certificates");
        chain_free(&chain);
        return 0;
    }
    for (uint8_t i = 0; i < chain.count; i++) {
        if (!key_security_level_met(chain.certificates[i].der, chain.certificates[i].len, i == 0)) {
            chain_free(&chain);
            return 0;
        }
    }
    chain.leaf = x509_from_der(chain.certificates[0].der, chain.certificates[0].len);
    if (chain.leaf == NULL) {
        chain_free(&chain);
        return 0;
    }
    chain_free(&identity->waiting);
    identity->waiting = chain;
    return 1;
}

// Each of the three decodes the key into storage of its own first: a
// call that refuses a key zeroes what it wrote, and the identity that
// the context already holds must stay as it was.
static int take_ecdsa_key(own_identity *identity, uint32_t cpu, const uint8_t *pem,
                          size_t pem_len) {
    uint8_t private_key[sizeof identity->ecdsa_private];
    uint8_t public_key[sizeof identity->ecdsa_public];
    const ch_cert *leaf = &identity->waiting.certificates[0];
    int taken = ch_p256_key_from_pem(cpu, pem, pem_len, leaf->der, leaf->len, private_key,
                                     public_key) == CH_OK;
    if (taken) {
        memcpy(identity->ecdsa_private, private_key, sizeof private_key);
        memcpy(identity->ecdsa_public, public_key, sizeof public_key);
        identity->ecdsa_pkey.kind = EVP_PKEY_KIND_ECDSA_P256;
        chain_take(&identity->ecdsa_chain, &identity->waiting);
    }
    OPENSSL_cleanse(private_key, sizeof private_key);
    return taken;
}

static int take_rsa_key(own_identity *identity, uint32_t cpu, const uint8_t *pem, size_t pem_len) {
    ch_rsa_priv *key = OPENSSL_malloc(sizeof *key);
    const ch_cert *leaf = &identity->waiting.certificates[0];
    int taken =
        key != NULL && ch_rsa_key_from_pem(cpu, pem, pem_len, leaf->der, leaf->len, key) == CH_OK;
    if (taken) {
        identity->rsa_key = *key;
        identity->rsa_pkey.kind = EVP_PKEY_KIND_RSA;
        chain_take(&identity->rsa_chain, &identity->waiting);
    }
    OPENSSL_clear_free(key, sizeof *key);
    return taken;
}

static int take_mldsa_key(own_identity *identity, uint32_t cpu, const uint8_t *pem,
                          size_t pem_len) {
    size_t keys_len = IDENTITY_MLDSA_SECRET_LEN + IDENTITY_MLDSA_PUBLIC_LEN;
    uint8_t *keys = OPENSSL_malloc(keys_len);
    const ch_cert *leaf = &identity->waiting.certificates[0];
    int taken = keys != NULL && ch_mldsa_key_from_pem(cpu, pem, pem_len, leaf->der, leaf->len, keys,
                                                      keys + IDENTITY_MLDSA_SECRET_LEN) == CH_OK;
    if (!taken) {
        OPENSSL_clear_free(keys, keys_len);
        return 0;
    }
    OPENSSL_clear_free(identity->mldsa_keys, keys_len);
    identity->mldsa_keys = keys;
    identity->mldsa_pkey.kind = EVP_PKEY_KIND_MLDSA87;
    chain_take(&identity->mldsa_chain, &identity->waiting);
    return 1;
}

// 1 where a chain waits for its key, or 0 with an error queued, whose
// text says what the program loads first.
static int chain_waits(const own_identity *identity, const char *detail) {
    if (identity->waiting.count == 0) {
        ERRQ_PUT_TEXT(ERR_LIB_SSL, SSL_R_NO_CERTIFICATE_ASSIGNED, detail);
        return 0;
    }
    return 1;
}

#define KEY_AFTER_CHAIN "load the certificate chain before its key"
#define CHAIN_AFTER_CERTIFICATE "load the certificate before the certificates of its chain"

static int take_key(own_identity *identity, uint32_t cpu, const uint8_t *pem, size_t pem_len) {
    return take_ecdsa_key(identity, cpu, pem, pem_len) ||
           take_rsa_key(identity, cpu, pem, pem_len) || take_mldsa_key(identity, cpu, pem, pem_len);
}

// chapulin reads a key through its PEM readers, so the DER is written as
// a PKCS #8 block, and else as a SEC 1 block. Each block is wiped.
static int take_der_key(own_identity *identity, uint32_t cpu, const uint8_t *der, size_t der_len) {
    const char *labels[] = {PEM_STRING_PKCS8INF, PEM_STRING_ECPRIVATEKEY};
    for (size_t i = 0; i < sizeof labels / sizeof labels[0]; i++) {
        size_t pem_len = 0;
        uint8_t *pem = pem_write_block(labels[i], der, der_len, &pem_len);
        if (pem == NULL) {
            return 0;
        }
        int taken = take_key(identity, cpu, pem, pem_len);
        OPENSSL_clear_free(pem, pem_len);
        if (taken) {
            return 1;
        }
    }
    return 0;
}

int own_identity_load_key(own_identity *identity, const char *path, int der, uint32_t cpu) {
    uint8_t *bytes = NULL;
    size_t bytes_len = 0;
    if (!chain_waits(identity, KEY_AFTER_CHAIN) || !host_read_file(path, &bytes, &bytes_len)) {
        return 0;
    }
    int taken = der ? take_der_key(identity, cpu, bytes, bytes_len)
                    : take_key(identity, cpu, bytes, bytes_len);
    OPENSSL_clear_free(bytes, bytes_len + 1); // the bytes spell the key
    if (!taken && der) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_ASN1_LIB,
                 "not a PKCS #8 or SEC 1 key chapulin signs with, or not the key of the "
                 "certificate");
    } else if (!taken) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_PEM_LIB,
                 "not a PEM key chapulin signs with, or not the key of the certificate");
    }
    return taken;
}

int own_identity_take_key(own_identity *identity, const uint8_t *pem, size_t pem_len,
                          uint32_t cpu) {
    if (!chain_waits(identity, KEY_AFTER_CHAIN)) {
        return 0;
    }
    if (!take_key(identity, cpu, pem, pem_len)) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_PRIVATE_KEY_MISMATCH,
                 "not the key of the certificate that waits for its key");
        return 0;
    }
    return 1;
}

int own_identity_is_set(const own_identity *identity) {
    return identity->ecdsa_chain.count != 0 || identity->rsa_chain.count != 0 ||
           identity->mldsa_chain.count != 0;
}

X509 *own_identity_certificate(const own_identity *identity) {
    const identity_chain *chains[] = {&identity->ecdsa_chain, &identity->rsa_chain,
                                      &identity->mldsa_chain};
    X509 *leaf = NULL;
    int kinds = 0;
    for (size_t i = 0; i < sizeof chains / sizeof chains[0]; i++) {
        if (chains[i]->count != 0) {
            leaf = chains[i]->leaf;
            kinds++;
        }
    }
    return kinds == 1 ? leaf : NULL;
}

EVP_PKEY *own_identity_private_key(own_identity *identity) {
    const identity_chain *chains[] = {&identity->ecdsa_chain, &identity->rsa_chain,
                                      &identity->mldsa_chain};
    EVP_PKEY *keys[] = {&identity->ecdsa_pkey, &identity->rsa_pkey, &identity->mldsa_pkey};
    EVP_PKEY *key = NULL;
    int kinds = 0;
    for (size_t i = 0; i < sizeof chains / sizeof chains[0]; i++) {
        if (chains[i]->count != 0) {
            key = keys[i];
            kinds++;
        }
    }
    return kinds == 1 ? key : NULL;
}

static void fill_slot(ch_identity *slot, const identity_chain *chain, const void *private_key,
                      size_t private_len, const uint8_t *public_key, size_t public_len) {
    if (chain->count == 0) {
        return;
    }
    slot->chain = chain->certificates;
    slot->chain_count = chain->count;
    slot->priv = private_key;
    slot->priv_len = private_len;
    slot->pub = public_key;
    slot->pub_len = public_len;
}

void own_identity_fill_server(const own_identity *identity, ch_srv_cfg *srv) {
    fill_slot(&srv->ecdsa_p256, &identity->ecdsa_chain, identity->ecdsa_private,
              sizeof identity->ecdsa_private, identity->ecdsa_public,
              sizeof identity->ecdsa_public);
    fill_slot(&srv->rsa_pss, &identity->rsa_chain, &identity->rsa_key, sizeof identity->rsa_key,
              identity->rsa_key.n, identity->rsa_key.n_len);
    fill_slot(
        &srv->mldsa87, &identity->mldsa_chain, identity->mldsa_keys, IDENTITY_MLDSA_SECRET_LEN,
        identity->mldsa_keys != NULL ? identity->mldsa_keys + IDENTITY_MLDSA_SECRET_LEN : NULL,
        IDENTITY_MLDSA_PUBLIC_LEN);
}

static size_t chain_len(const identity_chain *chain) {
    size_t len = 0;
    for (size_t i = 0; i < chain->count; i++) {
        len += chain->certificates[i].len;
    }
    return len;
}

int own_identity_fill_client(const own_identity *identity, ch_cfg *cfg) {
    fill_slot(&cfg->client_ecdsa_p256, &identity->ecdsa_chain, identity->ecdsa_private,
              sizeof identity->ecdsa_private, identity->ecdsa_public,
              sizeof identity->ecdsa_public);
    fill_slot(&cfg->client_rsa_pss, &identity->rsa_chain, &identity->rsa_key,
              sizeof identity->rsa_key, identity->rsa_key.n, identity->rsa_key.n_len);
    return identity->ecdsa_chain.count != 0 || identity->rsa_chain.count != 0;
}

size_t own_identity_chain_len_max(const own_identity *identity) {
    const identity_chain *chains[] = {&identity->waiting, &identity->ecdsa_chain,
                                      &identity->rsa_chain, &identity->mldsa_chain};
    size_t longest = 0;
    for (size_t i = 0; i < sizeof chains / sizeof chains[0]; i++) {
        size_t len = chain_len(chains[i]);
        longest = len > longest ? len : longest;
    }
    return longest;
}

// Writes the len bytes at der as copy's next certificate, at *at in its
// buffer, and moves *at past them.
static void chain_put(identity_chain *copy, size_t *at, const uint8_t *der, size_t len) {
    memcpy(copy->der + *at, der, len);
    copy->certificates[copy->count].der = copy->der + *at;
    copy->certificates[copy->count].len = len;
    copy->count++;
    *at += len;
}

// Writes to *copy the certificates of chain, and after them the added_len
// bytes at added where added is not NULL, in buffers of copy's own. copy's
// leaf is chain's, with a reference of its own. Returns 1, or 0 with an
// error queued and nothing to free: ERR_R_UNSUPPORTED past
// CHAIN_COUNT_MAX certificates, and ERR_R_MALLOC_FAILURE.
static int chain_copy(identity_chain *copy, const identity_chain *chain, const uint8_t *added,
                      size_t added_len) {
    size_t count = (size_t)chain->count + (added != NULL ? 1 : 0);
    if (count > CHAIN_COUNT_MAX) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_UNSUPPORTED, "a chain holds 255 certificates at most");
        return 0;
    }
    copy->der = OPENSSL_malloc(chain_len(chain) + added_len);
    copy->certificates = OPENSSL_malloc(count * sizeof *copy->certificates);
    copy->leaf = NULL;
    copy->count = 0;
    if (copy->der == NULL || copy->certificates == NULL) {
        chain_free(copy);
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE, NULL);
        return 0;
    }
    size_t at = 0;
    for (uint8_t i = 0; i < chain->count; i++) {
        chain_put(copy, &at, chain->certificates[i].der, chain->certificates[i].len);
    }
    if (added != NULL) {
        chain_put(copy, &at, added, added_len);
    }
    (void)X509_up_ref(chain->leaf);
    copy->leaf = chain->leaf;
    return 1;
}

int own_identity_copy_waiting(own_identity *identity, const own_identity *from) {
    if (from->waiting.count == 0) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_NO_CERTIFICATE_ASSIGNED,
                 "the context holds no certificate chain that waits for its key: call "
                 "SSL_CTX_use_certificate_chain_file first");
        return 0;
    }
    identity_chain copy;
    if (!chain_copy(&copy, &from->waiting, NULL, 0)) {
        return 0;
    }
    chain_free(&identity->waiting);
    identity->waiting = copy;
    return 1;
}

int own_identity_use_certificate(own_identity *identity, X509 *x) {
    // A chain of no certificate whose leaf is x, so that the copy holds x
    // alone.
    identity_chain alone = {NULL, NULL, x, 0};
    identity_chain chain;
    if (!key_security_level_met(x->der, x->der_len, 1) ||
        !chain_copy(&chain, &alone, x->der, x->der_len)) {
        return 0;
    }
    chain_free(&identity->waiting);
    identity->waiting = chain;
    return 1;
}

int own_identity_clear_chain(own_identity *identity) {
    if (!chain_waits(identity, CHAIN_AFTER_CERTIFICATE)) {
        return 0;
    }
    identity->waiting.count = 1;
    return 1;
}

int own_identity_add_chain_certificate(own_identity *identity, const X509 *x) {
    identity_chain chain;
    if (!chain_waits(identity, CHAIN_AFTER_CERTIFICATE) ||
        !key_security_level_met(x->der, x->der_len, 0) ||
        !chain_copy(&chain, &identity->waiting, x->der, x->der_len)) {
        return 0;
    }
    chain_free(&identity->waiting);
    identity->waiting = chain;
    return 1;
}

// The slot of a chain whose leaf has a key of kind, or NULL for a kind
// that chapulin signs with none of.
static identity_chain *kind_slot(own_identity *identity, evp_pkey_kind kind) {
    switch (kind) {
    case EVP_PKEY_KIND_ECDSA_P256:
        return &identity->ecdsa_chain;
    case EVP_PKEY_KIND_RSA:
        return &identity->rsa_chain;
    case EVP_PKEY_KIND_MLDSA87:
        return &identity->mldsa_chain;
    default:
        return NULL;
    }
}

// Writes to *built x, then each certificate of chain, as a chain of
// buffers of its own. Returns 1, or 0 with an error queued and nothing to
// free.
static int chain_build(identity_chain *built, X509 *x, const OPENSSL_STACK *chain) {
    identity_chain alone = {NULL, NULL, x, 0};
    if (!chain_copy(built, &alone, x->der, x->der_len)) {
        return 0;
    }
    int count = chain != NULL ? OPENSSL_sk_num(chain) : 0;
    for (int i = 0; i < count; i++) {
        const X509 *next = OPENSSL_sk_value(chain, i);
        identity_chain longer;
        if (!chain_copy(&longer, built, next->der, next->der_len)) {
            chain_free(built);
            return 0;
        }
        chain_free(built);
        *built = longer;
    }
    return 1;
}

// 1 where each certificate of chain meets OpenSSL's level 2 as a CA
// certificate, or 0 with an error queued.
static int chain_level_met(const OPENSSL_STACK *chain) {
    int count = chain != NULL ? OPENSSL_sk_num(chain) : 0;
    for (int i = 0; i < count; i++) {
        const X509 *next = OPENSSL_sk_value(chain, i);
        if (next == NULL) {
            ERRQ_PUT(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER, "the chain holds a NULL");
            return 0;
        }
        if (!key_security_level_met(next->der, next->der_len, 0)) {
            return 0;
        }
    }
    return 1;
}

int own_identity_use_pair(own_identity *identity, X509 *x, const EVP_PKEY *key,
                          const OPENSSL_STACK *chain, int override, uint32_t cpu) {
    // OpenSSL's order: the levels, the kinds of the two keys, and a slot
    // that holds one already. A key the layer reads is of a kind that has
    // a slot, so a certificate of another kind has no key that matches.
    if (!key_security_level_met(x->der, x->der_len, 1) || !chain_level_met(chain)) {
        return 0;
    }
    const identity_chain *slot = key->kind == x->key.kind ? kind_slot(identity, key->kind) : NULL;
    if (slot == NULL) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_PRIVATE_KEY_MISMATCH,
                 "the key is not of the certificate's kind");
        return 0;
    }
    // OpenSSL's slot holds a certificate that waits for its key too.
    int same_kind_waits =
        identity->waiting.count != 0 && identity->waiting.leaf->key.kind == x->key.kind;
    if (!override && (slot->count != 0 || same_kind_waits)) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_NOT_REPLACING_CERTIFICATE, NULL);
        return 0;
    }
    identity_chain built;
    if (!chain_build(&built, x, chain)) {
        return 0;
    }
    identity_chain earlier = identity->waiting;
    identity->waiting = built;
    if (!take_key(identity, cpu, key->pem, key->pem_len)) {
        chain_free(&identity->waiting);
        identity->waiting = earlier;
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_PRIVATE_KEY_MISMATCH, "not the key of the certificate");
        return 0;
    }
    // The pair replaced the slot of its kind alone, and a chain of
    // another kind waits on, as OpenSSL keeps that kind's certificate.
    if (same_kind_waits) {
        chain_free(&earlier);
    } else {
        identity->waiting = earlier;
    }
    return 1;
}

int own_identity_has_mldsa(const own_identity *identity) {
    return identity->mldsa_chain.count != 0;
}

void own_identity_free(own_identity *identity) {
    chain_free(&identity->waiting);
    chain_free(&identity->ecdsa_chain);
    chain_free(&identity->rsa_chain);
    chain_free(&identity->mldsa_chain);
    OPENSSL_clear_free(identity->mldsa_keys, IDENTITY_MLDSA_SECRET_LEN + IDENTITY_MLDSA_PUBLIC_LEN);
    OPENSSL_cleanse(identity, sizeof *identity);
}
