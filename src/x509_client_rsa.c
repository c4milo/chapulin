// x509.c compiled once more, for the chain a client sends to a server
// whose clients' CA has an RSA key (x509_client.h, docs/decisions.md 257):
// that text's RSA-PSS arms, a leaf whose one purpose is id-kp-clientAuth,
// and the names below.
#include "x509_client.h"

#ifdef X509_CLIENT_ALGORITHMS

#define X509_COPY_RSA 1
#define X509_COPY_CERT_MAX CH_X509_DEFAULT_MAX_RSA

// After x509_client.h, which includes x509.h and x509_der.h: the names
// then apply to x509.c's text and to no declaration of those headers.
#undef x509_read_spki
#define x509_read_spki x509_read_spki_rsa
#define x509_verify_leaf x509_client_chain_rsa
#define x509_leaf_info x509_client_leaf_info

#include "x509.c"

#endif // X509_CLIENT_ALGORITHMS
