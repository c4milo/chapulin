// Early data (RFC 9846 section 4.3.10). Contract in openssl/ssl.h.
//
// chapulin's client sends no early data, and its server takes none. A
// ticket whose server allows early data still resumes a full TLS 1.3
// handshake, so each call says what happens: none goes out.
#include "ssl_calls.h"

#include "error_queue.h"

uint32_t SSL_SESSION_get_max_early_data(const SSL_SESSION *s) {
    (void)s;
    return 0;
}

int SSL_write_early_data(SSL *s, const void *buf, size_t num, size_t *written) {
    (void)s;
    (void)buf;
    (void)num;
    if (written != NULL) {
        *written = 0;
    }
    ERRQ_PUT(ERR_LIB_SSL, ERR_R_UNSUPPORTED, "chapulin's client sends no early data");
    return 0;
}

int SSL_get_early_data_status(const SSL *s) {
    (void)s;
    return SSL_EARLY_DATA_NOT_SENT;
}
