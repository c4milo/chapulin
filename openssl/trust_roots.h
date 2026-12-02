// The roots a client trusts: the trust anchors chapulin's chain walk
// takes (webpki_cfg.h), read from the PEM files a program names. The
// layer reads the files and chapulin decodes them: the layer parses no
// certificate.
#ifndef CHAPULIN_OPENSSL_TRUST_ROOTS_H
#define CHAPULIN_OPENSSL_TRUST_ROOTS_H

#include <stddef.h>
#include <stdint.h>

#include "chapulin_object.h"

// The DER of the certificates of one file, which the anchors point into.
typedef struct root_block {
    struct root_block *next;
    size_t der_len;
    uint8_t der[];
} root_block;

typedef struct {
    ch_trust_anchor *anchors; // what ch_cfg.anchors takes
    size_t count;             // what ch_cfg.anchor_count takes
    root_block *blocks;
    // The certificate revocation lists of the same files, which a server
    // checks its clients' chains against (docs/decisions.md 262).
    ch_crl *crls;     // what ch_srv_cfg.client_crls takes
    size_t crl_count; // what ch_srv_cfg.client_crl_count takes
} trust_roots;

// Each adds the certificates of its source to roots and returns 1.
// Returns 0, with an error queued and roots unchanged, when it added
// none. A certificate whose subject and key roots already holds adds
// nothing.
//  - _file: one PEM bundle, which ch_anchors_from_pem takes or refuses
//    whole, or one file of certificate revocation lists, which
//    ch_crls_from_pem takes or refuses whole. OpenSSL's file lookup
//    reads both kinds of block, and a file of one kind is what chapulin
//    reads.
//  - _directory: every regular file of the directory that is such a
//    bundle. A file that is not is skipped.
//  - _defaults: the file SSL_CERT_FILE names and the directory
//    SSL_CERT_DIR names, or else the first system bundle that exists.
int trust_roots_add_file(trust_roots *roots, const char *path);
int trust_roots_add_directory(trust_roots *roots, const char *path);
int trust_roots_add_defaults(trust_roots *roots);

void trust_roots_free(trust_roots *roots);

#endif
