// Contract in trust_roots.h.
#include "trust_roots.h"

#include <dirent.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>

#include "error_queue.h"
#include "host_system.h"
#include "pem_write.h"
#include "self_signed.h"
#include "x509_crl.h"
#include "x509_object.h"

// The longest path of a file in a directory of roots, in bytes.
#define ROOT_PATH_LEN_MAX 4096
// The hexadecimal digits of the hash that starts a file's name in a
// directory of roots, as OpenSSL writes its 32 bits.
#define HASH_NAME_DIGITS 8

// Where a system keeps its bundle of roots: Debian and Arch, Fedora and
// RHEL, openSUSE, RHEL's extracted bundle, then Alpine, macOS and
// OpenBSD, then FreeBSD.
static const char *const system_bundles[] = {
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
    "/usr/local/share/certs/ca-root-nss.crt",
};

// How many blocks a PEM text can hold: its "-----BEGIN " marks.
static size_t count_blocks(const uint8_t *pem, size_t pem_len) {
    static const char mark[] = "-----BEGIN ";
    size_t count = 0;
    for (size_t i = 0; i + sizeof mark - 1 <= pem_len; i++) {
        if (pem[i] == '-' && memcmp(pem + i, mark, sizeof mark - 1) == 0) {
            count++;
        }
    }
    return count;
}

// 1 when n bytes of held and of anchor are equal. A length of 0 compares
// no byte, so a NULL pointer with it is never read.
static int same_bytes(const uint8_t *held, const uint8_t *anchor, size_t n) {
    return n == 0 || memcmp(held, anchor, n) == 0;
}

// 1 when roots holds anchor already: its Name, its key and its
// certificate. A root renewed under its own Name and key is a second
// anchor, because the walk reads each anchor's certificate
// (docs/decisions.md 263): an expired copy before a current one must
// not hide it.
static int holds(const trust_roots *roots, const ch_trust_anchor *anchor) {
    for (size_t i = 0; i < roots->count; i++) {
        const ch_trust_anchor *held = &roots->anchors[i];
        if (held->name_len == anchor->name_len && held->spki_len == anchor->spki_len &&
            held->certificate_len == anchor->certificate_len &&
            same_bytes(held->name, anchor->name, anchor->name_len) &&
            same_bytes(held->spki, anchor->spki, anchor->spki_len) &&
            same_bytes(held->certificate, anchor->certificate, anchor->certificate_len)) {
            return 1;
        }
    }
    return 0;
}

// Grows *array, which holds count anchors, to hold more beside them.
// Returns 0, with *array as it was, when memory runs out.
static int grow(ch_trust_anchor **array, size_t count, size_t more) {
    ch_trust_anchor *grown = OPENSSL_realloc(*array, (count + more) * sizeof *grown);
    if (grown == NULL) {
        return 0;
    }
    *array = grown;
    return 1;
}

// Appends the decoded anchors that roots does not hold yet, and each one
// that OpenSSL calls self-signed to the self-signed arrays too. Each
// anchor goes to the arrays of RFC 5280 with CH_ANCHOR_RFC5280 set.
// Returns 0 when an array cannot grow. Each array then keeps its anchors,
// and is longer than they need.
static int append(trust_roots *roots, const ch_trust_anchor *decoded, size_t decoded_count) {
    if (!grow(&roots->anchors, roots->count, decoded_count) ||
        !grow(&roots->anchors_rfc5280, roots->count, decoded_count) ||
        !grow(&roots->self_signed, roots->self_signed_count, decoded_count) ||
        !grow(&roots->self_signed_rfc5280, roots->self_signed_count, decoded_count)) {
        return 0;
    }
    for (size_t i = 0; i < decoded_count; i++) {
        if (holds(roots, &decoded[i])) {
            continue;
        }
        ch_trust_anchor flagged = decoded[i];
        flagged.flags |= CH_ANCHOR_RFC5280;
        roots->anchors_rfc5280[roots->count] = flagged;
        roots->anchors[roots->count++] = decoded[i];
        if (self_signed(decoded[i].certificate, decoded[i].certificate_len)) {
            roots->self_signed_rfc5280[roots->self_signed_count] = flagged;
            roots->self_signed[roots->self_signed_count++] = decoded[i];
        }
    }
    return 1;
}

// OpenSSL's loader reads each certificate of a file with d2i_X509, and
// takes none of the file when one does not decode. x509_from_der refuses
// what d2i_X509 refuses (x509_object.h). Returns 1 when every
// certificate decodes.
static int each_decodes(const ch_trust_anchor *decoded, size_t decoded_count) {
    for (size_t i = 0; i < decoded_count; i++) {
        X509 *x = x509_from_der(decoded[i].certificate, decoded[i].certificate_len);
        if (x == NULL) {
            return 0;
        }
        X509_free(x);
    }
    return 1;
}

// Decodes one PEM text and adds its certificates. Returns 1, or 0 when
// chapulin refuses the text, a certificate does not decode as OpenSSL
// decodes it, or memory runs out, with nothing added.
static int add_pem(trust_roots *roots, const uint8_t *pem, size_t pem_len) {
    size_t block_max = count_blocks(pem, pem_len);
    size_t der_len =
        pem_len / 4 * 3 + 3; // a DER buffer of this length holds any file (pem_files.h)
    if (block_max == 0) {
        return 0;
    }
    root_block *block = OPENSSL_malloc(sizeof *block + der_len);
    ch_trust_anchor *decoded = OPENSSL_malloc(block_max * sizeof *decoded);
    size_t decoded_count = 0;
    int added = block != NULL && decoded != NULL &&
                ch_anchors_from_pem(pem, pem_len, block->der, der_len, decoded, block_max,
                                    &decoded_count) == CH_OK &&
                each_decodes(decoded, decoded_count) && append(roots, decoded, decoded_count);
    OPENSSL_free(decoded);
    if (!added) {
        OPENSSL_free(block);
        return 0;
    }
    block->der_len = der_len;
    block->next = roots->blocks;
    roots->blocks = block;
    return 1;
}

// Appends the decoded revocation lists. Returns 0 when the array cannot
// grow.
static int append_crls(trust_roots *roots, const ch_crl *decoded, size_t decoded_count) {
    ch_crl *grown =
        OPENSSL_realloc(roots->crls, (roots->crl_count + decoded_count) * sizeof *grown);
    if (grown == NULL) {
        return 0;
    }
    roots->crls = grown;
    memcpy(roots->crls + roots->crl_count, decoded, decoded_count * sizeof *decoded);
    roots->crl_count += decoded_count;
    return 1;
}

// Decodes one PEM text of certificate revocation lists and adds them.
// Returns 1, or 0 when chapulin refuses the text or memory runs out, with
// nothing added and nothing left allocated.
static int add_crl_pem(trust_roots *roots, const uint8_t *pem, size_t pem_len) {
    size_t block_max = count_blocks(pem, pem_len);
    size_t der_len = pem_len / 4 * 3 + 3; // as add_pem's buffer
    if (block_max == 0) {
        return 0;
    }
    root_block *block = OPENSSL_malloc(sizeof *block + der_len);
    ch_crl *decoded = OPENSSL_malloc(block_max * sizeof *decoded);
    size_t decoded_count = 0;
    int added = block != NULL && decoded != NULL &&
                ch_crls_from_pem(pem, pem_len, block->der, der_len, decoded, block_max,
                                 &decoded_count) == CH_OK &&
                append_crls(roots, decoded, decoded_count);
    OPENSSL_free(decoded);
    if (!added) {
        OPENSSL_free(block);
        return 0;
    }
    block->der_len = der_len;
    block->next = roots->blocks;
    roots->blocks = block;
    return 1;
}

int trust_roots_add_file(trust_roots *roots, const char *path) {
    uint8_t *pem = NULL;
    size_t pem_len = 0;
    if (!host_read_file(path, &pem, &pem_len)) {
        return 0;
    }
    int added = add_pem(roots, pem, pem_len) || add_crl_pem(roots, pem, pem_len);
    OPENSSL_free(pem);
    if (!added) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_PEM_LIB,
                 "the file is not a PEM bundle of certificates or of revocation lists");
    }
    return added;
}

int trust_roots_add_crl_file(trust_roots *roots, const char *path) {
    uint8_t *pem = NULL;
    size_t pem_len = 0;
    if (!host_read_file(path, &pem, &pem_len)) {
        return 0;
    }
    int added = add_crl_pem(roots, pem, pem_len);
    OPENSSL_free(pem);
    if (!added) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_PEM_LIB, "the file is not a PEM file of revocation lists");
    }
    return added;
}

int trust_roots_add_certificate(trust_roots *roots, const X509 *x) {
    size_t pem_len = 0;
    uint8_t *pem = pem_write_block(PEM_STRING_X509, x->der, x->der_len, &pem_len);
    if (pem == NULL) {
        return 0;
    }
    int added = add_pem(roots, pem, pem_len);
    OPENSSL_free(pem);
    if (!added) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_X509_LIB, "chapulin does not take the certificate as a root");
    }
    return added;
}

int trust_roots_add_crl(trust_roots *roots, const X509_CRL *crl) {
    size_t pem_len = 0;
    uint8_t *pem = pem_write_block(PEM_STRING_X509_CRL, crl->der, crl->der_len, &pem_len);
    if (pem == NULL) {
        return 0;
    }
    int added = add_crl_pem(roots, pem, pem_len);
    OPENSSL_free(pem);
    if (!added) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_X509_LIB, "chapulin does not take the revocation list");
    }
    return added;
}

// 1 for a lowercase hexadecimal digit, as OpenSSL writes a hash.
static int is_hash_digit(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

// 1 when name has the form of the names OpenSSL reads in a directory of
// roots: the HASH_NAME_DIGITS hexadecimal digits of a subject name's
// hash, a dot, and a decimal number, with an r before the number for a
// revocation list (OpenSSL's X509_LOOKUP_hash_dir). OpenSSL opens a file
// by such a name alone, so a certificate under any other name is no root
// there, and is none here. The layer does not compute the hash: a file
// whose name has the form and another certificate's hash is still read
// (docs/openssl.md).
static int name_is_hashed(const char *name) {
    size_t at = 0;
    while (at < HASH_NAME_DIGITS && is_hash_digit(name[at])) {
        at++;
    }
    if (at != HASH_NAME_DIGITS || name[at] != '.') {
        return 0;
    }
    at++;
    if (name[at] == 'r') {
        at++;
    }
    size_t digits = 0;
    while (name[at] >= '0' && name[at] <= '9') {
        at++;
        digits++;
    }
    return digits != 0 && name[at] == '\0';
}

// Adds the file name of directory path when its name has the form
// name_is_hashed takes and it is a regular file that decodes. Returns 1
// when it added the file.
static int add_directory_entry(trust_roots *roots, const char *path, const char *name) {
    char file[ROOT_PATH_LEN_MAX];
    struct stat status;
    size_t path_len = strlen(path);
    size_t name_len = strlen(name);
    if (!name_is_hashed(name)) {
        return 0;
    }
    if (path_len + 1 + name_len + 1 > sizeof file) {
        return 0;
    }
    memcpy(file, path, path_len);
    file[path_len] = '/';
    memcpy(file + path_len + 1, name, name_len + 1);
    if (stat(file, &status) != 0 || !S_ISREG(status.st_mode)) {
        return 0;
    }
    int added = trust_roots_add_file(roots, file);
    if (!added) {
        ERR_clear_error(); // a file that is no bundle is skipped, and is no error
    }
    return added;
}

int trust_roots_add_directory(trust_roots *roots, const char *path) {
    DIR *directory = path != NULL ? opendir(path) : NULL;
    if (directory == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_SYS_LIB, "the directory of roots cannot be read");
        return 0;
    }
    int added = 0;
    for (const struct dirent *entry = readdir(directory); entry != NULL;
         entry = readdir(directory)) {
        added += add_directory_entry(roots, path, entry->d_name);
    }
    (void)closedir(directory);
    if (added == 0) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_PEM_LIB,
                 "the directory holds no PEM bundle of certificates or of revocation lists under "
                 "a name of OpenSSL's form, such as 9d66eef0.0");
    }
    return added > 0;
}

int trust_roots_add_defaults(trust_roots *roots) {
    const char *file = getenv("SSL_CERT_FILE");
    const char *directory = getenv("SSL_CERT_DIR");
    if (file != NULL || directory != NULL) {
        int added = file != NULL && trust_roots_add_file(roots, file);
        added += directory != NULL && trust_roots_add_directory(roots, directory);
        return added > 0;
    }
    for (size_t i = 0; i < sizeof system_bundles / sizeof system_bundles[0]; i++) {
        if (trust_roots_add_file(roots, system_bundles[i])) {
            ERR_clear_error(); // the bundles tried before this one
            return 1;
        }
    }
    return 0;
}

void trust_roots_free(trust_roots *roots) {
    root_block *block = roots->blocks;
    while (block != NULL) {
        root_block *next = block->next;
        OPENSSL_free(block);
        block = next;
    }
    OPENSSL_free(roots->anchors);
    OPENSSL_free(roots->anchors_rfc5280);
    OPENSSL_free(roots->self_signed);
    OPENSSL_free(roots->self_signed_rfc5280);
    OPENSSL_free(roots->crls);
    roots->anchors = NULL;
    roots->anchors_rfc5280 = NULL;
    roots->self_signed = NULL;
    roots->self_signed_rfc5280 = NULL;
    roots->blocks = NULL;
    roots->count = 0;
    roots->self_signed_count = 0;
    roots->crls = NULL;
    roots->crl_count = 0;
}
