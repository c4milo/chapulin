// DH parameters, of which the layer keeps nothing. Contracts in
// openssl/dh.h and openssl/pem.h.
//
// A server of TLS 1.2 or older runs DHE over the parameters a program
// sets. TLS 1.3 negotiates a named group in the key_share and
// supported_groups extensions (RFC 9846 §4.2.7, §4.2.8) and reads no
// parameters, in OpenSSL as in chapulin. So SSL_CTX_set_tmp_dh keeps
// nothing (ssl_ctx.c), and DH_check calls no parameters good
// (docs/decisions.md 253).
//
// The reads still refuse a file that holds no block of DH parameters,
// so a program learns that it named the wrong file. pem_text.c reads the
// block by OpenSSL's rules, and chapulin opens its DER SEQUENCE
// (x509_fields.h, ch_x509_sequence_open). The reads take no INTEGER out
// of that SEQUENCE, because no call uses one.
#include "chapulin_object.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/dh.h>
#include <openssl/err.h>
#include <openssl/pem.h>

#include "error_queue.h"
#include "pem_text.h"

struct dh_st {
    // OpenSSL counts the references to each object. The layer has no
    // DH_up_ref, so the count is 1 until DH_free.
    int references;
};

// The label the reads take. OpenSSL also takes an X9.42 block, which
// the layer reads as a block of another label.
static int dh_label(const char *label) {
    return strcmp(label, PEM_STRING_DHPARAMS) == 0;
}

// Whether a block's bytes are one DER SEQUENCE. Returns 1, or 0 with an
// error queued.
static int block_is_sequence(const pem_block *block) {
    ch_x509_range tlv = {block->der, block->der_len};
    ch_x509_range content = {NULL, 0};
    if (ch_x509_sequence_open(&tlv, &content) != CH_OK) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_ASN1_LIB, "the block's bytes are not one DER SEQUENCE");
        return 0;
    }
    return 1;
}

static void dh_release(DH *dh) {
    if (dh != NULL && --dh->references == 0) {
        OPENSSL_free(dh);
    }
}

// The read both PEM calls make.
static DH *read_params(pem_text *text, DH **x) {
    pem_block block;
    if (!pem_text_read(text, dh_label, "Expecting: " PEM_STRING_DHPARAMS, &block)) {
        return NULL;
    }
    int sequence = block_is_sequence(&block);
    OPENSSL_free(block.der);
    if (!sequence) {
        return NULL;
    }
    DH *dh = OPENSSL_zalloc(sizeof *dh);
    if (dh == NULL) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE, NULL);
        return NULL;
    }
    dh->references = 1;
    if (x != NULL) {
        dh_release(*x);
        *x = dh;
    }
    return dh;
}

DH *PEM_read_bio_DHparams(BIO *out, DH **x, pem_password_cb *cb, void *u) {
    (void)cb;
    (void)u;
    if (out == NULL) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return NULL;
    }
    pem_text text;
    pem_text_from_bio(&text, out);
    return read_params(&text, x);
}

DH *PEM_read_DHparams(FILE *out, DH **x, pem_password_cb *cb, void *u) {
    (void)cb;
    (void)u;
    if (out == NULL) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return NULL;
    }
    pem_text text;
    pem_text_from_file(&text, out);
    return read_params(&text, x);
}

void DH_free(DH *dh) {
    dh_release(dh);
}

int DH_check(const DH *dh, int *codes) {
    if (codes != NULL) {
        *codes = 0;
    }
    ERRQ_PUT(ERR_LIB_DH, dh == NULL ? ERR_R_PASSED_NULL_PARAMETER : ERR_R_UNSUPPORTED,
             "TLS 1.3 uses no DH parameters, so the layer calls none good");
    return 0;
}
