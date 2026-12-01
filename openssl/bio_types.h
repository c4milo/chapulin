// What a BIO and a BIO_METHOD hold (openssl/bio.h). The BIO files alone
// include this header: every other file of the layer reads a BIO through
// the calls a program has.
#ifndef CHAPULIN_OPENSSL_BIO_TYPES_H
#define CHAPULIN_OPENSSL_BIO_TYPES_H

#include <stdatomic.h>

#include <openssl/bio.h>

struct bio_method_st {
    int type;
    const char *name;
    int (*bwrite)(BIO *, const char *, int);
    int (*bwrite_ex)(BIO *, const char *, size_t, size_t *);
    int (*bread)(BIO *, char *, int);
    int (*bread_ex)(BIO *, char *, size_t, size_t *);
    int (*bputs)(BIO *, const char *);
    long (*ctrl)(BIO *, int, long, void *);
    int (*create)(BIO *);
    int (*destroy)(BIO *);
};

struct bio_st {
    const BIO_METHOD *method;
    atomic_int references;
    int init;         // 1 once the kind can read and write
    int shutdown;     // BIO_CLOSE: the BIO frees what it holds when it is freed
    int flags;        // the retry flags, and BIO_FLAGS_IN_EOF
    int retry_reason; // a BIO_RR_ value under BIO_FLAGS_IO_SPECIAL
    int num;          // the kind's own number: a descriptor for a socket
    void *ptr;        // the kind's own storage
    BIO *next_bio;
    BIO *prev_bio;
};

#endif
