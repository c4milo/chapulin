// The read of a bundle of certificates and revocation lists, and its
// entries. Contracts in openssl/pem.h and openssl/x509.h.
//
// The read follows OpenSSL 3.6.5's PEM_X509_INFO_read_bio_ex
// (crypto/pem/pem_info.c), which 4.0.3 keeps: PEM_read_bio takes each
// block, of any label, and the read ends where it finds no begin line.
// pem_text.c reads each block by OpenSSL's rules, and chapulin's readers
// read the certificates and the lists (x509_object.h, x509_crl.h).
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>

#include "error_queue.h"
#include "pem_text.h"
#include "stack_free_thunk.h"
#include "stack_trim.h"
#include "x509_crl.h"
#include "x509_object.h"

// OpenSSL's PEM_STRING_PKCS8INF: OpenSSL reads a block whose label holds
// it as a private key.
#define KEY_LABEL_PART "PRIVATE KEY"

void X509_INFO_free(X509_INFO *a) {
    if (a == NULL) {
        return;
    }
    X509_free(a->x509);
    X509_CRL_free(a->crl);
    OPENSSL_free(a->enc_data);
    OPENSSL_free(a);
}

// Frees one entry of a stack the read made through X509_INFO_free's own
// type, whatever line's macro frees the stack.
static void info_free_thunk(OPENSSL_sk_freefunc func, void *item) {
    (void)func;
    X509_INFO_free(item);
}

// One read: the stack it appends to, and the entry the next blocks fill.
typedef struct {
    OPENSSL_STACK *stack;
    X509_INFO *entry; // NULL until a block fills a field
} info_read;

// Appends the entry, which then belongs to the stack. Returns 1, or 0
// with an error queued.
static int push_entry(info_read *read) {
    if (read->entry == NULL) {
        return 1;
    }
    if (OPENSSL_sk_push(read->stack, read->entry) == 0) {
        return 0;
    }
    read->entry = NULL;
    return 1;
}

// The entry a block fills. filled says whether the entry holds the
// block's field already: OpenSSL then appends it and starts the next
// one. Returns NULL with an error queued.
static X509_INFO *entry_for(info_read *read, int filled) {
    if (filled && !push_entry(read)) {
        return NULL;
    }
    if (read->entry == NULL) {
        read->entry = OPENSSL_zalloc(sizeof *read->entry);
        if (read->entry == NULL) {
            ERRQ_PUT(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE, NULL);
        }
    }
    return read->entry;
}

// OpenSSL decrypts a block with a header under the program's password.
// The layer reads no block under a password. Returns 1 for a block with
// no header, or 0 with an error queued.
static int no_header(size_t header_len) {
    if (header_len != 0) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_UNSUPPORTED,
                 "the block has a header: the layer reads no block under a password");
        return 0;
    }
    return 1;
}

static int take_certificate(info_read *read, const pem_block *block, size_t header_len) {
    X509_INFO *entry = entry_for(read, read->entry != NULL && read->entry->x509 != NULL);
    if (entry == NULL || !no_header(header_len)) {
        return 0;
    }
    entry->x509 = x509_from_der(block->der, block->der_len);
    if (entry->x509 == NULL) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_ASN1_LIB, NULL); // as OpenSSL's read after d2i_X509
        return 0;
    }
    return 1;
}

static int take_list(info_read *read, const pem_block *block, size_t header_len) {
    X509_INFO *entry = entry_for(read, read->entry != NULL && read->entry->crl != NULL);
    if (entry == NULL || !no_header(header_len)) {
        return 0;
    }
    entry->crl = x509_crl_from_der(block->der, block->der_len);
    if (entry->crl == NULL) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_ASN1_LIB, NULL); // as OpenSSL's read after d2i_X509_CRL
        return 0;
    }
    return 1;
}

// Takes one block. Returns 1, or 0 with an error queued.
static int take_block(info_read *read, const pem_block *block, size_t header_len) {
    const char *label = block->label;
    if (strcmp(label, PEM_STRING_X509) == 0 || strcmp(label, PEM_STRING_X509_OLD) == 0) {
        return take_certificate(read, block, header_len);
    }
    if (strcmp(label, PEM_STRING_X509_CRL) == 0) {
        return take_list(read, block, header_len);
    }
    if (strcmp(label, PEM_STRING_X509_TRUSTED) == 0) {
        // Its bytes hold the certificate's trust settings after the
        // certificate (X509_CERT_AUX), which the layer would drop.
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_UNSUPPORTED,
                 "the layer keeps no trust settings, so it reads no TRUSTED CERTIFICATE block");
        return 0;
    }
    if (strstr(label, KEY_LABEL_PART) != NULL) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_UNSUPPORTED,
                 "the layer reads no key from a bundle, so it reads no PRIVATE KEY block");
        return 0;
    }
    return 1; // a block of another label, which OpenSSL drops
}

// Takes every block up to the end of the text. Returns 1, or 0 with an
// error queued.
static int read_blocks(info_read *read, pem_text *text) {
    // Each block takes two pieces or more, so the text bound ends the
    // loop first.
    for (size_t blocks = 0; blocks < PEM_TEXT_LEN_MAX; blocks++) {
        pem_block block;
        size_t header_len = 0;
        int got = pem_text_next(text, &block, &header_len);
        if (got <= 0) {
            return got == 0;
        }
        int taken = take_block(read, &block, header_len);
        // A block of a key's label holds the key's bytes.
        OPENSSL_clear_free(block.der, block.der_len);
        if (!taken) {
            return 0;
        }
    }
    ERRQ_PUT(ERR_LIB_PEM, ERR_R_UNSUPPORTED, "the text passes 16 MiB before its end");
    return 0;
}

// Frees the entries of stack past the first held, and drops them.
static void drop_entries(OPENSSL_STACK *stack, int held) {
    for (int i = held; i < OPENSSL_sk_num(stack); i++) {
        X509_INFO_free(OPENSSL_sk_value(stack, i));
    }
    stack_trim(stack, held);
}

STACK_OF(X509_INFO) *
    PEM_X509_INFO_read_bio(BIO *bp, STACK_OF(X509_INFO) * sk, pem_password_cb *cb, void *u) {
    (void)cb;
    (void)u;
    if (bp == NULL) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return NULL;
    }
    info_read read = {.stack = (OPENSSL_STACK *)sk};
    if (read.stack == NULL) {
        read.stack = stack_set_free_thunk(OPENSSL_sk_new_null(), info_free_thunk);
        if (read.stack == NULL) {
            return NULL;
        }
    }
    int held = OPENSSL_sk_num(read.stack);
    pem_text text;
    pem_text_from_bio(&text, bp);
    if (read_blocks(&read, &text) && push_entry(&read)) {
        return (STACK_OF(X509_INFO) *)read.stack;
    }
    X509_INFO_free(read.entry);
    drop_entries(read.stack, held);
    if (sk == NULL) {
        OPENSSL_sk_free(read.stack);
    }
    return NULL;
}
