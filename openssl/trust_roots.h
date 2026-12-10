// The roots a client trusts: the trust anchors chapulin's chain walk
// takes (webpki_cfg.h), read from the PEM files a program names. The
// layer reads the files and chapulin decodes them: the layer parses no
// certificate.
#ifndef CHAPULIN_OPENSSL_TRUST_ROOTS_H
#define CHAPULIN_OPENSSL_TRUST_ROOTS_H

#include <stddef.h>
#include <stdint.h>

#include <openssl/types.h>

#include "chapulin_object.h"

// The DER of the certificates of one file, which the anchors point into.
typedef struct root_block {
    struct root_block *next;
    size_t der_len;
    uint8_t der[];
} root_block;

typedef struct {
    // Every root: what ch_srv_cfg.client_anchors and client_anchor_count
    // take under X509_V_FLAG_PARTIAL_CHAIN.
    ch_trust_anchor *anchors;
    size_t count;
    // The roots that OpenSSL calls self-signed (self_signed.h), in the
    // same order: what the two fields take without that flag
    // (docs/decisions.md 263).
    ch_trust_anchor *self_signed;
    size_t self_signed_count;
    // The same roots in the same order, each with CH_ANCHOR_RFC5280: what
    // ch_cfg.anchors takes, with count or self_signed_count. OpenSSL holds
    // a server's chain to RFC 5280's rules under every root, and a
    // server refuses the bit on the roots of its clients
    // (docs/decisions.md 296).
    ch_trust_anchor *anchors_rfc5280;
    ch_trust_anchor *self_signed_rfc5280;
    root_block *blocks;
    // The certificate revocation lists of the same files, which a server
    // checks its clients' chains against (docs/decisions.md 262).
    ch_crl *crls;     // what ch_srv_cfg.client_crls takes
    size_t crl_count; // what ch_srv_cfg.client_crl_count takes
} trust_roots;

// Each adds the certificates of its source to roots and returns 1.
// Returns 0, with an error queued and the roots and lists of roots
// unchanged, when it added none. An array of roots may then have grown,
// so trust_roots_free still frees roots. A certificate that roots already
// holds adds nothing.
//  - _file: one PEM bundle, which ch_anchors_from_pem takes or refuses
//    whole, or one file of certificate revocation lists, which
//    ch_crls_from_pem takes or refuses whole. OpenSSL's file lookup
//    reads both kinds of block, and a file of one kind is what chapulin
//    reads.
//  - _directory: every regular file of the directory that is such a
//    bundle and whose name has the form OpenSSL reads there, such as
//    9d66eef0.0 for certificates and 9d66eef0.r0 for revocation lists.
//    Any other file is skipped.
//  - _defaults: the file SSL_CERT_FILE names and the directory
//    SSL_CERT_DIR names, or else the first system bundle that exists.
int trust_roots_add_file(trust_roots *roots, const char *path);
// Adds the lists of one file of certificate revocation lists, which
// ch_crls_from_pem takes or refuses whole, and returns 1. Returns 0, with
// an error queued and roots unchanged, when it added none.
int trust_roots_add_crl_file(trust_roots *roots, const char *path);
int trust_roots_add_directory(trust_roots *roots, const char *path);
// Each adds one object that a program holds, as _file adds a file that
// holds it alone: the layer writes its DER as one PEM block, which
// chapulin then decodes. Each returns 1. A certificate that roots holds
// already adds no anchor, and a list adds a second copy, which changes no
// verdict. Each returns 0, with an error queued and roots unchanged, when
// chapulin refuses the object or memory runs out.
int trust_roots_add_certificate(trust_roots *roots, const X509 *x);
int trust_roots_add_crl(trust_roots *roots, const X509_CRL *crl);
int trust_roots_add_defaults(trust_roots *roots);

void trust_roots_free(trust_roots *roots);

#endif
