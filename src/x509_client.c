// The chain a client sends to a server (x509_client.h): the one caller of
// the two copies of x509.c, which picks the copy of the CA's algorithm.
#include "x509_client.h"

#ifdef X509_CLIENT_ALGORITHMS

#include "ch_assert.h"
#include "result.h"

int x509_verify_client_leaf(uint8_t algorithm, const uint8_t *ca_key, size_t ca_key_len,
                            const uint8_t *list, size_t list_len, x509_client_leaf_info *out,
                            uint8_t *alert) {
    // The configuration check admits these two values and no other.
    CH_ASSERT(algorithm == X509_CLIENT_ECDSA_P256 || algorithm == X509_CLIENT_RSA_PSS);
    CH_ASSERT(ca_key != NULL && out != NULL && alert != NULL);
    // A clients' CA has one key, so the second pin slot of x509.c's text
    // stays empty.
    int rc = algorithm == X509_CLIENT_ECDSA_P256
                 ? x509_client_chain_ecdsa(list, list_len, ca_key, ca_key_len, NULL, 0, out, alert)
                 : x509_client_chain_rsa(list, list_len, ca_key, ca_key_len, NULL, 0, out, alert);
    if (rc != CH_OK) {
        return rc;
    }
    out->algorithm = algorithm;
    return CH_OK;
}

#endif // X509_CLIENT_ALGORITHMS
