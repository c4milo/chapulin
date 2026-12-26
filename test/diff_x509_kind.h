// The two kinds of chain the certificate differential runs its rows
// for, and the verifier of each. The first kind is the chain a server
// sends: x509.c verifies it under the build's one algorithm, and the
// spec answers x509parse. The second is the chain a client sends
// (x509_client.h, docs/decisions.md 257): the two copies of x509.c
// verify it, one for each algorithm, and the spec answers
// x509parse_client. A binary holds the second kind when it defines
// CH_X509_CLIENT_TEST. Included by diff_x509.h after certd_build_alg;
// test/diff_test.c is the one translation unit.
#ifndef CH_DIFF_X509_KIND_H
#define CH_DIFF_X509_KIND_H

// One kind of chain, and the extension sets a leaf of the kind carries.
// The purpose in each set is the kind's: id-kp-serverAuth (...0301) or
// id-kp-clientAuth (...0302).
typedef struct {
    int client; // 0: the chain a server sends. 1: the chain a client sends.
    // The profile's required pair: keyUsage(digitalSignature) critical
    // and extendedKeyUsage of the one purpose.
    const char *exts_hex;
    // The extendedKeyUsage alone, with no keyUsage.
    const char *exts_eku_only_hex;
    // The required pair plus one extension whose extnID breaks X.690
    // §8.19.2: subidentifier 37 padded to 0x80 0x25, then a final
    // subidentifier left incomplete (0xa5). Each certificate is
    // genuinely CA-signed, so the extnID rule alone rejects it. Without
    // the rule the extension would read as unknown non-critical and the
    // leaf would pass.
    const char *exts_oid_pad_hex;
    const char *exts_oid_cut_hex;
    // The required pair of the other kind's leaf.
    const char *exts_other_kind_hex;
} certd_chain_kind;

#define CERTD_PAIR_SERVER_HEX                                                                      \
    "300e0603551d0f0101ff04040302078030130603551d25040c300a06082b06010505070301"
#define CERTD_PAIR_CLIENT_HEX                                                                      \
    "300e0603551d0f0101ff04040302078030130603551d25040c300a06082b06010505070302"

static const certd_chain_kind certd_server_chain = {
    0,
    CERTD_PAIR_SERVER_HEX,
    "30130603551d25040c300a06082b06010505070301",
    CERTD_PAIR_SERVER_HEX "30140604551d8025040c300a06082b06010505070301",
    CERTD_PAIR_SERVER_HEX "30130603551da5040c300a06082b06010505070301",
    CERTD_PAIR_CLIENT_HEX,
};
#ifdef X509_CLIENT_ALGORITHMS
static const certd_chain_kind certd_client_chain = {
    1,
    CERTD_PAIR_CLIENT_HEX,
    "30130603551d25040c300a06082b06010505070302",
    CERTD_PAIR_CLIENT_HEX "30140604551d8025040c300a06082b06010505070302",
    CERTD_PAIR_CLIENT_HEX "30130603551da5040c300a06082b06010505070302",
    CERTD_PAIR_SERVER_HEX,
};
#endif

// The kind the rows are for. diff_x509_client points it at
// certd_client_chain for its pass and back.
static const certd_chain_kind *certd_kind = &certd_server_chain;

// Writes the spec's verdict command for a list of the kind under test:
// x509parse for the chain a server sends, and x509parse_client for the
// chain a client sends. test/spec_coverage.py reads each op's name from
// its format string.
static void certd_command(char *cmd, size_t cmd_len, const char *alg, const char *ca_hex,
                          const char *list_hex) {
    if (certd_kind->client) {
        (void)snprintf(cmd, cmd_len, "x509parse_client %s %s %s", alg, ca_hex, list_hex);
    } else {
        (void)snprintf(cmd, cmd_len, "x509parse %s %s %s", alg, ca_hex, list_hex);
    }
}

// 1 when the C side answers a row of alg. x509.c answers for the
// build's one algorithm. Its two copies answer for a client's chain in
// each algorithm, whatever the build's own algorithm is.
static int certd_c_answers(const char *alg) {
    return certd_kind->client || strcmp(alg, certd_build_alg) == 0;
}

// What a verifier writes for a leaf it accepts, in one shape for both
// kinds of chain. The key buffer holds an RSA-3072 modulus, the longest
// key of either kind in every build.
typedef struct {
    uint8_t key[384];
    size_t key_len;
    uint32_t epoch;
    uint8_t epoch_ok;
} certd_leaf;

#ifdef X509_CLIENT_ALGORITHMS
// x509_verify_client_leaf over one list: the copy of alg, under the
// one key of a clients' CA.
static int certd_verify_client(const char *alg, const uint8_t *list, size_t list_len,
                               const uint8_t *ca_key, size_t ca_len, certd_leaf *leaf,
                               uint8_t *alert) {
    x509_client_leaf_info info;
    uint8_t algorithm = strcmp(alg, "rsa") == 0 ? X509_CLIENT_RSA_PSS : X509_CLIENT_ECDSA_P256;
    int rc = x509_verify_client_leaf(0, algorithm, ca_key, ca_len, list, list_len, &info, alert);
    if (rc != CH_OK) {
        return rc;
    }
    if (info.algorithm != algorithm || info.key_len > sizeof leaf->key) {
        die("cert: the client verifier wrote another algorithm or a key too long");
    }
    memcpy(leaf->key, info.key, info.key_len);
    leaf->key_len = info.key_len;
    leaf->epoch = info.epoch;
    leaf->epoch_ok = info.epoch_ok;
    return CH_OK;
}
#endif

// The verifier of certd_kind over one list under one CA key:
// x509_verify_leaf with pin slot B empty, or x509_verify_client_leaf.
// It writes *leaf on CH_OK alone.
static int certd_verify(const char *alg, const uint8_t *list, size_t list_len,
                        const uint8_t *ca_key, size_t ca_len, certd_leaf *leaf, uint8_t *alert) {
#ifdef X509_CLIENT_ALGORITHMS
    if (certd_kind->client) {
        return certd_verify_client(alg, list, list_len, ca_key, ca_len, leaf, alert);
    }
#endif
    (void)alg;
    x509_leaf_info info;
    int rc = x509_verify_leaf(0, list, list_len, ca_key, ca_len, NULL, 0, &info, alert);
    if (rc != CH_OK) {
        return rc;
    }
    memcpy(leaf->key, info.key, info.key_len);
    leaf->key_len = info.key_len;
    leaf->epoch = info.epoch;
    leaf->epoch_ok = info.epoch_ok;
    return CH_OK;
}

#endif
