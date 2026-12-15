// The clients a server on the device arm refuses, each with the code and
// the alert srv_client_auth_device.h states: a chain the CA verifier
// refuses, a leaf no pin names, a CertificateVerify that proves no key,
// and a flight with a message missing.
//
// Included by test/srv_client_device_test.c alone, after its script and
// its REFUSED macro.
#ifndef CH_TEST_SRV_CLIENT_DEVICE_REFUSAL_TESTS_H
#define CH_TEST_SRV_CLIENT_DEVICE_REFUSAL_TESTS_H

#include "x509_client.h"

static const uint8_t no_certificate[4] = {0x30, 0x02, 0x05, 0x00};

// A chain under a CA key alone: the verifier's code and alert go out as
// they are (x509_client.h).
static void test_chain_refusals(void) {
    // A chain of the other algorithm. An RSA certificate is longer than
    // the ECDSA verifier's entry cap, and the RSA verifier reads a P-256
    // certificate and refuses its signature algorithm.
    script s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    s.certs[0] = (script_cert){clientv_leaf_rsa, sizeof clientv_leaf_rsa};
    s.key = KEY_RSA;
    s.scheme = SIGALG_RSA_PSS_RSAE_SHA256;
    REFUSED(&s, CH_CLIENT_AUTH_REQUIRED, CH_EPROTO, ALERT_BAD_CERTIFICATE);
    s = under_ca_key(CH_CLIENT_CA_RSA_PSS);
    s.certs[0] = (script_cert){clientv_leaf_p256, sizeof clientv_leaf_p256};
    s.key = KEY_P256;
    s.scheme = SIGALG_ECDSA_P256_SHA256;
    REFUSED(&s, CH_CLIENT_AUTH_REQUIRED, CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE);

    // The leaf's one purpose: a certificate for a server, one with both
    // purposes and one with no extendedKeyUsage.
    s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    s.certs[0] = (script_cert){clientv_leaf_server_p256, sizeof clientv_leaf_server_p256};
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE);
    s.certs[0] = (script_cert){clientv_leaf_both_p256, sizeof clientv_leaf_both_p256};
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE);
    s.certs[0] = (script_cert){clientv_leaf_no_eku_p256, sizeof clientv_leaf_no_eku_p256};
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE);
    s = under_ca_key(CH_CLIENT_CA_RSA_PSS);
    s.certs[0] = (script_cert){clientv_leaf_server_rsa, sizeof clientv_leaf_server_rsa};
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE);

    // A key that did not sign the leaf, in the CA key's place.
    s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    s.ca_key = clientv_leaf_p256_key;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_UNKNOWN_CA);
    s = under_ca_key(CH_CLIENT_CA_RSA_PSS);
    s.ca_key = clientv_leaf_rsa_key;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_UNKNOWN_CA);

    // A leaf one byte past the entry cap, and an entry that is no
    // certificate.
    s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    s.certs[0] = (script_cert){clientv_leaf_over_p256, sizeof clientv_leaf_over_p256};
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_BAD_CERTIFICATE);
    s.certs[0] = (script_cert){no_certificate, sizeof no_certificate};
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_BAD_CERTIFICATE);
}

// The framing of a list under a CA key alone: an entry with extensions,
// which the reader refuses as it does under pins, and one entry more than
// the leaf and its intermediate, which the verifier refuses (x509.h).
static void test_chain_framing(void) {
    script s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    s.entry_extension = 1;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_UNSUPPORTED_EXTENSION);
    s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    s.certs[0] = (script_cert){clientv_leaf_via_int_p256, sizeof clientv_leaf_via_int_p256};
    s.certs[1] = (script_cert){clientv_int_p256, sizeof clientv_int_p256};
    s.certs[2] = (script_cert){clientv_leaf_p256, sizeof clientv_leaf_p256};
    s.cert_count = 3;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE);
}

// A copy of the P-256 leaf whose key names an algorithm this server
// verifies no signature under, and the hash of its SubjectPublicKeyInfo.
// The first id-ecPublicKey of a certificate is its key's algorithm: the
// signature's algorithm is ecdsa-with-SHA256, another OBJECT IDENTIFIER.
static uint8_t odd_key_leaf[sizeof clientv_leaf_p256];
static uint8_t odd_key_pin[CH_SPKI_PIN_LEN];

static int odd_key_leaf_ready(void) {
    static const uint8_t ec_public_key[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01};
    static uint8_t list[sizeof odd_key_leaf + 5];
    memcpy(odd_key_leaf, clientv_leaf_p256, sizeof odd_key_leaf);
    int changed = 0;
    for (size_t i = 0; i + sizeof ec_public_key <= sizeof odd_key_leaf && !changed; i++) {
        if (memcmp(odd_key_leaf + i, ec_public_key, sizeof ec_public_key) == 0) {
            odd_key_leaf[i + sizeof ec_public_key - 1] ^= 0x02;
            changed = 1;
        }
    }
    // One entry: the certificate behind its 3-byte length, and no extension.
    list[0] = 0;
    list[1] = (uint8_t)(sizeof odd_key_leaf >> 8);
    list[2] = (uint8_t)sizeof odd_key_leaf;
    memcpy(list + 3, odd_key_leaf, sizeof odd_key_leaf);
    list[sizeof list - 2] = 0;
    list[sizeof list - 1] = 0;
    x509_client_leaf_read leaf;
    uint8_t alert = 0;
    if (!changed || x509_client_read_leaf(0, list, sizeof list, &leaf, &alert) != CH_OK) {
        return 0;
    }
    memcpy(odd_key_pin, leaf.spki_sha256, sizeof odd_key_pin);
    return memcmp(odd_key_pin, clientv_leaf_p256_pin, sizeof odd_key_pin) != 0;
}

// A server that names pins alone.
static void test_pin_refusals(void) {
    // No pin names the client's key.
    script s = under_pins(CH_CLIENT_CA_ECDSA_P256, clientv_leaf_rsa_pin, 1);
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_BAD_CERTIFICATE);
    s = under_pins(CH_CLIENT_CA_RSA_PSS, second_pin, 2);
    REFUSED(&s, CH_CLIENT_AUTH_REQUIRED, CH_EAUTH, ALERT_BAD_CERTIFICATE);
    // A list the reader refuses: an entry with extensions, and a first
    // entry that is no certificate.
    s = under_pins(CH_CLIENT_CA_ECDSA_P256, both_pins, 2);
    s.entry_extension = 1;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_UNSUPPORTED_EXTENSION);
    s = under_pins(CH_CLIENT_CA_ECDSA_P256, both_pins, 2);
    s.certs[0] = (script_cert){no_certificate, sizeof no_certificate};
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_BAD_CERTIFICATE);
    // A pin names a key of an algorithm with no verifier here.
    CHECK(odd_key_leaf_ready());
    s = under_pins(CH_CLIENT_CA_ECDSA_P256, odd_key_pin, 1);
    s.certs[0] = (script_cert){odd_key_leaf, sizeof odd_key_leaf};
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE);
}

// The schemes of a CertificateVerify: one the request did not list, and a
// listed one that is not the scheme of the leaf's key.
static void test_certificate_verify_schemes(void) {
    // A CA key alone lists the scheme of its algorithm alone.
    script s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    s.scheme = SIGALG_RSA_PSS_RSAE_SHA256;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_HANDSHAKE_FAILURE);
    s = under_ca_key(CH_CLIENT_CA_RSA_PSS);
    s.scheme = SIGALG_ECDSA_P256_SHA256;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_HANDSHAKE_FAILURE);
    // Pins list both, and neither ecdsa_secp384r1_sha384 nor
    // rsa_pss_pss_sha256.
    s = under_pins(CH_CLIENT_CA_ECDSA_P256, both_pins, 2);
    s.scheme = 0x0503;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_HANDSHAKE_FAILURE);
    s = under_pins(CH_CLIENT_CA_RSA_PSS, both_pins, 2);
    s.scheme = 0x0809;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_HANDSHAKE_FAILURE);
    // A listed scheme that the leaf's key cannot produce.
    s = under_pins(CH_CLIENT_CA_ECDSA_P256, both_pins, 2);
    s.scheme = SIGALG_RSA_PSS_RSAE_SHA256;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_ILLEGAL_PARAMETER);
    s = under_pins(CH_CLIENT_CA_RSA_PSS, both_pins, 2);
    s.scheme = SIGALG_ECDSA_P256_SHA256;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_ILLEGAL_PARAMETER);
}

// The client's CertificateVerify: a signature that does not verify, one
// by another key, one over another content, a body that is not a scheme
// and a signature, and none at all.
static void test_certificate_verify(void) {
    script s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    s.flip_signature = 1;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_DECRYPT_ERROR);
    s = under_pins(CH_CLIENT_CA_RSA_PSS, both_pins, 2);
    s.flip_signature = 1;
    REFUSED(&s, CH_CLIENT_AUTH_REQUIRED, CH_EAUTH, ALERT_DECRYPT_ERROR);
    // The client holds a certificate and not its key.
    s = under_pins(CH_CLIENT_CA_ECDSA_P256, both_pins, 2);
    s.key = KEY_OTHER_P256;
    REFUSED(&s, CH_CLIENT_AUTH_REQUIRED, CH_EAUTH, ALERT_DECRYPT_ERROR);
    s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    s.key = KEY_OTHER_P256;
    REFUSED(&s, CH_CLIENT_AUTH_REQUIRED, CH_EAUTH, ALERT_DECRYPT_ERROR);
    // The signature covers the client's content: one over the content of
    // the server's direction fails.
    s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    s.server_context = 1;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_DECRYPT_ERROR);
    s = under_ca_key(CH_CLIENT_CA_RSA_PSS);
    s.server_context = 1;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_DECRYPT_ERROR);
    // A length that names one byte more than the signature, and one byte
    // fewer, which leaves a byte after it.
    s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    s.signature_len_add = 1;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_DECODE_ERROR);
    s.signature_len_add = -1;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_DECODE_ERROR);
    // A Finished where the CertificateVerify belongs: the client showed a
    // certificate and did not prove it holds the key.
    s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    s.send_verify = 0;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_UNEXPECTED_MESSAGE);
    s = under_pins(CH_CLIENT_CA_ECDSA_P256, both_pins, 2);
    s.send_verify = 0;
    REFUSED(&s, CH_CLIENT_AUTH_REQUIRED, CH_EPROTO, ALERT_UNEXPECTED_MESSAGE);
    test_certificate_verify_schemes();
}

// The order of the client's flight: no Certificate, a Certificate that no
// request asked for, and a Finished that does not verify. And a
// Certificate whose certificate_request_context is not empty, which the
// answer to a request of the handshake never has (RFC 9846 §4.4.2).
static void test_certificate_messages(void) {
    script s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    s.send_certificate = 0;
    s.send_verify = 0;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_UNEXPECTED_MESSAGE);
    s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    s.context_byte = 1;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_ILLEGAL_PARAMETER);
    s = under_pins(CH_CLIENT_CA_RSA_PSS, both_pins, 2);
    s.context_byte = 1;
    REFUSED(&s, CH_CLIENT_AUTH_REQUIRED, CH_EPROTO, ALERT_ILLEGAL_PARAMETER);
    // A server that asks for nothing takes no Certificate.
    s = presenting(CH_CLIENT_CA_ECDSA_P256);
    REFUSED(&s, CH_CLIENT_AUTH_NONE, CH_EPROTO, ALERT_UNEXPECTED_MESSAGE);
    // A chain and a signature that verify, and a Finished that does not:
    // the session is not connected, so it reports no client.
    s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    s.flip_finished = 1;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_DECRYPT_ERROR);
    CHECK(server.client_certified == 1);
    s = under_pins(CH_CLIENT_CA_RSA_PSS, both_pins, 2);
    s.flip_finished = 1;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_DECRYPT_ERROR);
    CHECK(server.client_certified == 1);
}

#endif
