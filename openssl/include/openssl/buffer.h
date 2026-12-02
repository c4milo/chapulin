// The BUF_MEM a memory BIO gives (openssl/bio.h, BIO_get_mem_ptr): the
// bytes the BIO holds and their count. A program reads one. The layer
// has no call that makes, grows or frees one.
#ifndef OPENSSL_BUFFER_H
#define OPENSSL_BUFFER_H

#include <stddef.h>

#include <openssl/types.h>

struct buf_mem_st {
    size_t length; // the bytes at data
    char *data;
    size_t max;          // the bytes the storage at data holds, which is length here
    unsigned long flags; // 0
};

#endif
