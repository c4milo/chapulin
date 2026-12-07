// The arm a server reads a client's leaf under, WEBPKI_ARM_CLIENT_LEAF
// (webpki.h, docs/decisions.md 257), against the two arms a client reads
// a server's chain under: what each arm requires of keyUsage,
// extendedKeyUsage, subjectAltName and basicConstraints. Each case is the
// corpus leaf or issuer with one extension replaced or removed.
//
// Included by test/webpki_cert_test.c after test/webpki_ext_mutants.h,
// whose base certificates and helpers it uses.
#ifndef CH_TEST_WEBPKI_EXT_CLIENT_MUTANTS_H
#define CH_TEST_WEBPKI_EXT_CLIENT_MUTANTS_H

#define CLIENT WEBPKI_ARM_CLIENT_LEAF
#define SERVER WEBPKI_ARM_SERVER_LEAF

// extendedKeyUsage: each leaf arm needs its own purpose, and the other
// arm's purpose alone does not do.
static void test_client_purpose(void) {
    // One KeyPurposeId, 1.3.6.1.5.5.7.3.2: clientAuth alone.
    uint8_t eku[] = {0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04, 0x0c, 0x30, 0x0a,
                     0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02};
    EXPECT_OK(mutant, with_extension(base_leaf, base_leaf_len, oid_eku, eku, sizeof eku), CLIENT);
    EXPECT_UNSUPPORTED(mutant, with_extension(base_leaf, base_leaf_len, oid_eku, eku, sizeof eku),
                       SERVER);
    eku[20] = 0x01; // serverAuth alone
    EXPECT_UNSUPPORTED(mutant, with_extension(base_leaf, base_leaf_len, oid_eku, eku, sizeof eku),
                       CLIENT);
    EXPECT_OK(mutant, with_extension(base_leaf, base_leaf_len, oid_eku, eku, sizeof eku), SERVER);
    eku[20] = 0x03; // codeSigning alone
    EXPECT_UNSUPPORTED(mutant, with_extension(base_leaf, base_leaf_len, oid_eku, eku, sizeof eku),
                       CLIENT);
    eku[19] = 0x04; // 1.3.6.1.5.5.7.4.2: clientAuth's last arc under another arc
    eku[20] = 0x02;
    EXPECT_UNSUPPORTED(mutant, with_extension(base_leaf, base_leaf_len, oid_eku, eku, sizeof eku),
                       CLIENT);
    // The corpus leaf names both purposes, so both arms take it.
    EXPECT_OK(base_leaf, base_leaf_len, CLIENT);
    // No extendedKeyUsage: neither leaf arm takes the leaf.
    EXPECT_UNSUPPORTED(mutant, with_extension(base_leaf, base_leaf_len, oid_eku, NULL, 0), CLIENT);
    // Malformed DER in the extension is malformed under either arm.
    static const uint8_t eku_empty[] = {0x30, 0x09, 0x06, 0x03, 0x55, 0x1d,
                                        0x25, 0x04, 0x02, 0x30, 0x00};
    EXPECT_BAD(mutant,
               with_extension(base_leaf, base_leaf_len, oid_eku, eku_empty, sizeof eku_empty),
               CLIENT);
}

// subjectAltName, keyUsage and basicConstraints on a client's leaf.
static void test_client_leaf_extensions(void) {
    // No subjectAltName: a client's leaf needs none, and a server's does.
    size_t n = with_extension(base_leaf, base_leaf_len, oid_san, NULL, 0);
    EXPECT_OK(mutant, n, CLIENT);
    CHECK(mutant_parsed.san == NULL && mutant_parsed.san_len == 0);
    uint8_t required = WEBPKI_EXT_KEY_USAGE | WEBPKI_EXT_EXT_KEY_USAGE;
    CHECK((mutant_parsed.seen & required) == required);
    CHECK((mutant_parsed.seen & WEBPKI_EXT_SAN) == 0);
    CHECK(mutant_parsed.is_ca == 0 && mutant_parsed.path_len == -1);
    EXPECT_UNSUPPORTED(mutant, n, SERVER);
    // A subjectAltName the leaf does carry is recorded as on a server's.
    EXPECT_OK(base_leaf, base_leaf_len, CLIENT);
    CHECK(mutant_parsed.san != NULL && (mutant_parsed.seen & WEBPKI_EXT_SAN) != 0);
    // keyUsage: digitalSignature, as a server's leaf.
    uint8_t ku[] = {0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01,
                    0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x05, 0x20}; // keyEncipherment alone
    EXPECT_UNSUPPORTED(mutant, with_extension(base_leaf, base_leaf_len, oid_ku, ku, sizeof ku),
                       CLIENT);
    ku[14] = 0x02;
    ku[15] = 0x04; // keyCertSign alone
    EXPECT_UNSUPPORTED(mutant, with_extension(base_leaf, base_leaf_len, oid_ku, ku, sizeof ku),
                       CLIENT);
    EXPECT_UNSUPPORTED(mutant, with_extension(base_leaf, base_leaf_len, oid_ku, NULL, 0), CLIENT);
    // basicConstraints: a client's leaf asserts no CA, and an issuer's
    // certificate is no client's leaf.
    static const uint8_t bc_ca[] = {0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01,
                                    0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff};
    EXPECT_UNSUPPORTED(
        mutant, with_extension(base_leaf, base_leaf_len, oid_bc, bc_ca, sizeof bc_ca), CLIENT);
    EXPECT_UNSUPPORTED(base_issuer, base_issuer_len, CLIENT);
    // An unknown critical extension is refused under this arm too.
    static const uint8_t critical_unknown[] = {0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x1e,
                                               0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00};
    EXPECT_UNSUPPORTED(
        mutant,
        with_first_extension(base_leaf, base_leaf_len, critical_unknown, sizeof critical_unknown),
        CLIENT);
}

// A value that names no arm reads as a server's leaf, the arm that
// requires the most: such a caller gets no weaker check.
static void test_unnamed_arm(void) {
    const int unnamed = WEBPKI_ARM_ISSUER_RFC5280 + 1;
    size_t n = with_extension(base_leaf, base_leaf_len, oid_san, NULL, 0);
    EXPECT_UNSUPPORTED(mutant, n, unnamed);
    EXPECT_UNSUPPORTED(mutant, n, -1);
    EXPECT_OK(base_leaf, base_leaf_len, unnamed);
    EXPECT_UNSUPPORTED(base_issuer, base_issuer_len, unnamed);
}

static void test_client_arm_mutants(void) {
    test_client_purpose();
    test_client_leaf_extensions();
    test_unnamed_arm();
}

#undef CLIENT
#undef SERVER

#endif
