// The bytes between an SSL's buffers and its BIOs. Contract in
// ssl_calls.h. Every byte chapulin reads or the layer sends passes one
// of these three calls.
#include "ssl_calls.h"

#include <errno.h>
#include <limits.h>
#include <string.h>

#include "error_queue.h"

// What a BIO call that moved no byte means for s. A BIO that says to
// make the call again gives a WANT value by what it waits for.
static int not_moved(SSL *s, BIO *bio, int n, int reading) {
    if (BIO_should_retry(bio)) {
        int wants_write = BIO_should_write(bio) != 0;
        s->want = wants_write ? SSL_WRITING : SSL_READING;
        s->last_error = wants_write ? SSL_ERROR_WANT_WRITE : SSL_ERROR_WANT_READ;
        return TRANSPORT_AGAIN;
    }
    if (reading && n == 0) {
        return TRANSPORT_END;
    }
    // The BIO failed. A socket BIO left its reason in errno.
    if (errno != 0) {
        ERRQ_PUT_SYSTEM_TEXT(errno, reading ? "the read BIO failed" : "the write BIO failed");
    }
    s->want = SSL_NOTHING;
    s->last_error = SSL_ERROR_SYSCALL;
    return TRANSPORT_FAILED;
}

int transport_flush(SSL *s) {
    while (s->output_off < s->output_len) {
        size_t left = s->output_len - s->output_off;
        errno = 0;
        int n = BIO_write(s->wbio, s->output + s->output_off, left > INT_MAX ? INT_MAX : (int)left);
        if (n <= 0) {
            return not_moved(s, s->wbio, n, 0);
        }
        s->output_off += (size_t)n;
    }
    s->output_off = 0;
    s->output_len = 0;
    s->want = SSL_NOTHING;
    return TRANSPORT_DONE;
}

// The bytes the next read of the BIO may take, of buffer. OpenSSL reads one
// record at a time unless read-ahead is set, so a record that it has not
// opened stays in the BIO. libpq and curl rely on that: when SSL_pending
// is 0, they wait for the socket. So with read_ahead clear the read takes
// the rest of the record's header, or the rest of the record that
// ch_tcp_record_len names, and no more (docs/decisions.md 294). The input
// starts at a record's first byte here, since the calls that read it take
// whole records and transport_fill moved what is left to the front.
static size_t fill_len(const SSL *s, size_t space) {
    if (s->read_ahead != 0) {
        return space;
    }
    size_t record_len = ch_tcp_record_len(s->input, s->input_len);
    size_t wanted = record_len == 0 ? REC_HDR : record_len;
    // An input that holds the record whole gets no call here, since its
    // reader takes the record or refuses it. If one came, the read takes
    // the buffer, as with read-ahead set.
    if (wanted <= s->input_len) {
        return space;
    }
    size_t missing = wanted - s->input_len;
    return missing < space ? missing : space;
}

int transport_fill(SSL *s) {
    if (s->input_off != 0) {
        memmove(s->input, s->input + s->input_off, s->input_len - s->input_off);
        s->input_len -= s->input_off;
        s->input_off = 0;
    }
    size_t space = sizeof s->input - s->input_len;
    if (space == 0) {
        // A whole record fits the input, and chapulin refuses a longer
        // one at its header. So a full input with no whole record cannot
        // happen, and the layer fails closed if it does.
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_INTERNAL_ERROR, "the input holds no whole record");
        s->last_error = SSL_ERROR_SSL;
        return TRANSPORT_FAILED;
    }
    errno = 0;
    int n = BIO_read(s->rbio, s->input + s->input_len, (int)fill_len(s, space));
    if (n <= 0) {
        return not_moved(s, s->rbio, n, 1);
    }
    s->input_len += (size_t)n;
    s->want = SSL_NOTHING;
    return TRANSPORT_DONE;
}

int transport_queue(SSL *s, const uint8_t *bytes, size_t len) {
    if (len > s->output_cap - s->output_len) {
        return 0;
    }
    memcpy(s->output + s->output_len, bytes, len);
    s->output_len += len;
    return 1;
}
