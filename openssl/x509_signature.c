// A certificate's signature and its algorithm, and the three accessors
// of an ASN1_STRING. Contracts in openssl/x509.h and openssl/asn1.h.
#include "x509_object.h"

int ASN1_STRING_length(const ASN1_STRING *x) {
    return x->length;
}

int ASN1_STRING_type(const ASN1_STRING *x) {
    return x->type;
}

const unsigned char *ASN1_STRING_get0_data(const ASN1_STRING *x) {
    return x->data;
}

void x509_signature_fill(X509 *x) {
    x509_algorithm_fill(&x->signature_algorithm, &x->fields.signature_algorithm,
                        &x->fields.signature_parameters);
    // ch_x509_fields_read gives the BIT STRING's bytes after its count
    // of unused bits, which it requires to be 0: 65,535 bytes at most.
    x->signature.length = (int)x->fields.signature.len;
    x->signature.type = V_ASN1_BIT_STRING;
    x->signature.data = (unsigned char *)x->fields.signature.bytes;
    x->signature.flags = ASN1_STRING_FLAG_BITS_LEFT;
}

void X509_get0_signature(const ASN1_BIT_STRING **psig, const X509_ALGOR **palg, const X509 *x) {
    if (psig != NULL) {
        *psig = x != NULL ? &x->signature : NULL;
    }
    if (palg != NULL) {
        *palg = x != NULL ? &x->signature_algorithm : NULL;
    }
}

int X509_get_signature_nid(const X509 *x) {
    return object_nid(x->fields.signature_algorithm.bytes, x->fields.signature_algorithm.len);
}

// The bits of security OpenSSL states for a signature under a digest:
// 4 for each byte of the digest, and less for the two that have known
// collisions. 0 for a number that is no digest of the layer's.
static int digest_security_bits(int digest) {
    switch (digest) {
    case NID_md5:
        return 39;
    case NID_sha1:
        return 63;
    case NID_sha224:
        return 112;
    case NID_sha256:
        return 128;
    case NID_sha384:
        return 192;
    case NID_sha512:
        return 256;
    default:
        return 0;
    }
}

// The bits of security of a signature algorithm that names no digest by
// its number, as OpenSSL states them. 0 for RSASSA-PSS, whose digest is
// in its parameters, which the layer does not read.
static int signature_security_bits(int signature) {
    switch (signature) {
    case NID_ED25519:
        return 128;
    case NID_ML_DSA_87:
        return 256;
    default:
        return 0;
    }
}

// 1 for the digests TLS signs with (RFC 9846 §4.2.3 and its
// predecessors), which OpenSSL marks with X509_SIG_INFO_TLS.
static int digest_is_of_tls(int digest) {
    return digest == NID_sha1 || digest == NID_sha256 || digest == NID_sha384 ||
           digest == NID_sha512;
}

int X509_get_signature_info(CH_OPENSSL_API_CONST X509 *x, int *mdnid, int *pknid, int *secbits,
                            uint32_t *flags) {
    int signature = X509_get_signature_nid(x);
    int digest = NID_undef;
    int key = NID_undef;
    if (signature == NID_undef || !OBJ_find_sigid_algs(signature, &digest, &key)) {
        return 0;
    }
    int bits =
        digest != NID_undef ? digest_security_bits(digest) : signature_security_bits(signature);
    if (bits == 0) {
        return 0;
    }
    if (mdnid != NULL) {
        *mdnid = digest;
    }
    if (pknid != NULL) {
        *pknid = key;
    }
    if (secbits != NULL) {
        *secbits = bits;
    }
    if (flags != NULL) {
        int of_tls = digest != NID_undef ? digest_is_of_tls(digest) : 1;
        *flags = X509_SIG_INFO_VALID | (of_tls ? X509_SIG_INFO_TLS : 0);
    }
    return 1;
}
