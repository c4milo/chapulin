// One error queue for each thread: a ring of ERRQ_ENTRIES codes in
// thread-local storage. An entry holds its text itself, so the ring
// points to no memory that the layer must free or that a program can
// (INV-96). A code that leaves the ring leaves its text in the slot, and
// the next code of that slot writes over it.
// Contract in openssl/err.h and error_queue.h.
#include "error_queue.h"

#include <stdio.h>
#include <string.h>

#include <openssl/bio.h>

typedef struct {
    unsigned long code;
    const char *file; // __FILE__ of the call that put the code
    int line;
    int marks;                    // how many times ERR_set_mark marked this code
    char detail[ERRQ_DETAIL_CAP]; // the entry's own copy, empty for no text
} errq_entry;

// Copies detail into entry, cut to the buffer. No call here sets errno,
// which a program may read after the call that failed.
static void detail_copy(errq_entry *entry, const char *detail) {
    size_t len = detail != NULL ? strnlen(detail, sizeof entry->detail - 1) : 0;
    if (len > 0) {
        memcpy(entry->detail, detail, len);
    }
    entry->detail[len] = '\0';
}

typedef struct {
    errq_entry entries[ERRQ_ENTRIES];
    size_t first; // index of the oldest code
    size_t count; // codes held, 0 to ERRQ_ENTRIES
} errq_ring;

static _Thread_local errq_ring errq;

static void put(unsigned long code, const char *file, int line, const char *detail) {
    if (errq.count == ERRQ_ENTRIES) {
        errq.first = (errq.first + 1) % ERRQ_ENTRIES;
        errq.count--;
    }
    errq_entry *entry = &errq.entries[(errq.first + errq.count) % ERRQ_ENTRIES];
    entry->code = code;
    entry->file = file;
    entry->line = line;
    detail_copy(entry, detail);
    entry->marks = 0;
    errq.count++;
}

void errq_put(int lib, int reason, const char *file, int line, const char *detail) {
    put(ERR_PACK(lib, 0, reason), file, line, detail);
}

void errq_put_system(int errno_value, const char *file, int line, const char *detail) {
    put(ERR_SYSTEM_FLAG | ((unsigned int)errno_value & ERR_SYSTEM_MASK), file, line, detail);
}

// The entry at position from the oldest, or NULL for an empty queue. A
// newest of 1 names the newest code in its place.
static const errq_entry *entry_at(int newest) {
    if (errq.count == 0) {
        return NULL;
    }
    size_t position = newest ? errq.count - 1 : 0;
    return &errq.entries[(errq.first + position) % ERRQ_ENTRIES];
}

static unsigned long read_entry(const errq_entry *entry, const char **file, int *line) {
    if (entry == NULL) {
        return 0;
    }
    if (file != NULL) {
        *file = entry->file;
    }
    if (line != NULL) {
        *line = entry->line;
    }
    return entry->code;
}

static void drop_oldest(void) {
    if (errq.count > 0) {
        errq.first = (errq.first + 1) % ERRQ_ENTRIES;
        errq.count--;
    }
}

unsigned long ERR_get_error_line(const char **file, int *line) {
    unsigned long code = read_entry(entry_at(0), file, line);
    drop_oldest();
    return code;
}

unsigned long ERR_get_error(void) {
    return ERR_get_error_line(NULL, NULL);
}

unsigned long ERR_peek_error_line(const char **file, int *line) {
    return read_entry(entry_at(0), file, line);
}

unsigned long ERR_peek_error(void) {
    return read_entry(entry_at(0), NULL, NULL);
}

unsigned long ERR_peek_last_error_line(const char **file, int *line) {
    return read_entry(entry_at(1), file, line);
}

unsigned long ERR_peek_last_error(void) {
    return read_entry(entry_at(1), NULL, NULL);
}

void ERR_clear_error(void) {
    errq.first = 0;
    errq.count = 0;
}

// The newest entry, which a program may mark, or NULL for an empty queue.
static errq_entry *newest_entry(void) {
    if (errq.count == 0) {
        return NULL;
    }
    return &errq.entries[(errq.first + errq.count - 1) % ERRQ_ENTRIES];
}

int ERR_set_mark(void) {
    errq_entry *entry = newest_entry();
    if (entry == NULL) {
        return 0;
    }
    entry->marks++;
    return 1;
}

int ERR_pop_to_mark(void) {
    errq_entry *entry = newest_entry();
    while (entry != NULL && entry->marks == 0) {
        errq.count--;
        entry = newest_entry();
    }
    if (entry == NULL) {
        return 0;
    }
    entry->marks--;
    return 1;
}

const char *ERR_lib_error_string(unsigned long e) {
    switch (ERR_GET_LIB(e)) {
    case ERR_LIB_SYS:
        return "system library";
    case ERR_LIB_DH:
        return "Diffie-Hellman routines";
    case ERR_LIB_EVP:
        return "digital envelope routines";
    case ERR_LIB_PEM:
        return "PEM routines";
    case ERR_LIB_X509:
        return "x509 certificate routines";
    case ERR_LIB_ASN1:
        return "asn1 encoding routines";
    case ERR_LIB_CRYPTO:
        return "common libcrypto routines";
    case ERR_LIB_SSL:
        return "SSL routines";
    case ERR_LIB_BIO:
        return "BIO routines";
    case ERR_LIB_PKCS12:
        return "PKCS12 routines";
    case ERR_LIB_RAND:
        return "random number generator";
    default:
        return NULL;
    }
}

const char *ERR_reason_error_string(unsigned long e) {
    if (ERR_SYSTEM_ERROR(e)) {
        return NULL;
    }
    return errq_reason_text(ERR_GET_LIB(e), ERR_GET_REASON(e));
}

void ERR_error_string_n(unsigned long e, char *buf, size_t len) {
    if (buf == NULL || len == 0) {
        return;
    }
    const char *lib = ERR_lib_error_string(e);
    const char *reason = ERR_reason_error_string(e);
    char reason_number[32];
    if (reason == NULL) {
        (void)snprintf(reason_number, sizeof reason_number, "reason(%d)", ERR_GET_REASON(e));
        reason = reason_number;
    }
    (void)snprintf(buf, len, "error:%08lX:%s::%s", e, lib != NULL ? lib : "lib", reason);
}

char *ERR_error_string(unsigned long e, char *buf) {
    static _Thread_local char thread_text[256];
    char *out = buf != NULL ? buf : thread_text;
    ERR_error_string_n(e, out, sizeof thread_text);
    return out;
}

// One line for an entry: OpenSSL's form, a thread number, the code's
// text, the place that wrote it and the detail.
static void write_entry(const errq_entry *entry, int (*cb)(const char *, size_t, void *), void *u) {
    char text[256];
    char line[512];
    ERR_error_string_n(entry->code, text, sizeof text);
    int n = snprintf(line, sizeof line, "%s:%s:%d:%s\n", text,
                     entry->file != NULL ? entry->file : "", entry->line, entry->detail);
    if (n > 0) {
        size_t line_len = (size_t)n < sizeof line ? (size_t)n : sizeof line - 1;
        (void)cb(line, line_len, u);
    }
}

void ERR_print_errors_cb(int (*cb)(const char *str, size_t len, void *u), void *u) {
    while (errq.count > 0) {
        errq_entry entry = *entry_at(0);
        drop_oldest();
        write_entry(&entry, cb, u);
    }
}

static int write_to_file(const char *str, size_t len, void *u) {
    return fwrite(str, 1, len, u) == len;
}

void ERR_print_errors_fp(FILE *fp) {
    ERR_print_errors_cb(write_to_file, fp);
}

static int write_to_bio(const char *str, size_t len, void *u) {
    return BIO_write(u, str, (int)len) > 0;
}

void ERR_print_errors(BIO *bp) {
    ERR_print_errors_cb(write_to_bio, bp);
}
