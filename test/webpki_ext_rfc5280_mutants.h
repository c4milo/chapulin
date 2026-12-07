// The two arms the walk reads a server's chain under when an anchor holds
// CH_ANCHOR_RFC5280 (webpki.h, docs/decisions.md 296), against the strict
// arms: the leaf needs no keyUsage, extendedKeyUsage or subjectAltName,
// and the issuer needs a basicConstraints that asserts cA, critical or
// not. An extension that is present keeps its rule. Then
// webpki_web_profile_holds on each arm.
//
// Included by test/webpki_cert_test.c after test/webpki_ext_mutants.h,
// whose base certificates and helpers it uses.
#ifndef CH_TEST_WEBPKI_EXT_RFC5280_MUTANTS_H
#define CH_TEST_WEBPKI_EXT_RFC5280_MUTANTS_H

#define LEAF5280 WEBPKI_ARM_SERVER_LEAF_RFC5280
#define ISSUER5280 WEBPKI_ARM_ISSUER_RFC5280

// basicConstraints that asserts cA, not critical.
static const uint8_t bc_ca_noncritical[] = {0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13,
                                            0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff};

// The leaf arm: each of the three extensions the strict arm requires may
// be absent, and each that is present keeps its rule.
static void test_rfc5280_leaf_absent(void) {
    static uint8_t bare[X509MUT_CAP];
    EXPECT_OK(base_leaf, base_leaf_len, LEAF5280);
    CHECK(webpki_web_profile_holds(&mutant_parsed, LEAF5280) == 1);
    EXPECT_OK(mutant, with_extension(base_leaf, base_leaf_len, oid_san, NULL, 0), LEAF5280);
    CHECK(mutant_parsed.san == NULL && webpki_web_profile_holds(&mutant_parsed, LEAF5280) == 0);
    EXPECT_OK(mutant, with_extension(base_leaf, base_leaf_len, oid_ku, NULL, 0), LEAF5280);
    CHECK(webpki_web_profile_holds(&mutant_parsed, LEAF5280) == 0);
    size_t n = with_extension(base_leaf, base_leaf_len, oid_eku, NULL, 0);
    EXPECT_OK(mutant, n, LEAF5280);
    CHECK(webpki_web_profile_holds(&mutant_parsed, LEAF5280) == 0);
    EXPECT_UNSUPPORTED(mutant, n, WEBPKI_ARM_SERVER_LEAF);
    // All three absent at once.
    memcpy(bare, mutant, n);
    n = with_extension(bare, n, oid_ku, NULL, 0);
    memcpy(bare, mutant, n);
    n = with_extension(bare, n, oid_san, NULL, 0);
    EXPECT_OK(mutant, n, LEAF5280);
    uint8_t three = WEBPKI_EXT_KEY_USAGE | WEBPKI_EXT_EXT_KEY_USAGE | WEBPKI_EXT_SAN;
    CHECK((mutant_parsed.seen & three) == 0 && mutant_parsed.is_ca == 0);
    CHECK(webpki_web_profile_holds(&mutant_parsed, LEAF5280) == 0);
}

static void test_rfc5280_leaf_present(void) {
    // keyUsage without digitalSignature: keyCertSign alone.
    static const uint8_t ku_cert_sign[] = {0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01,
                                           0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x02, 0x04};
    EXPECT_UNSUPPORTED(
        mutant, with_extension(base_leaf, base_leaf_len, oid_ku, ku_cert_sign, sizeof ku_cert_sign),
        LEAF5280);
    // extendedKeyUsage of clientAuth alone.
    static const uint8_t eku_client[] = {0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25,
                                         0x04, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b,
                                         0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02};
    EXPECT_UNSUPPORTED(
        mutant, with_extension(base_leaf, base_leaf_len, oid_eku, eku_client, sizeof eku_client),
        LEAF5280);
    // A leaf that asserts cA, and an issuer's certificate.
    EXPECT_UNSUPPORTED(mutant,
                       with_extension(base_leaf, base_leaf_len, oid_bc, bc_ca_noncritical,
                                      sizeof bc_ca_noncritical),
                       LEAF5280);
    EXPECT_UNSUPPORTED(base_issuer, base_issuer_len, LEAF5280);
    // An unknown critical extension.
    static const uint8_t critical_unknown[] = {0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x24,
                                               0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00};
    EXPECT_UNSUPPORTED(
        mutant,
        with_first_extension(base_leaf, base_leaf_len, critical_unknown, sizeof critical_unknown),
        LEAF5280);
}

// The issuer arm: a basicConstraints that asserts cA is the one
// extension it requires, and it may be non-critical.
static void test_rfc5280_issuer_constraints(void) {
    EXPECT_OK(base_issuer, base_issuer_len, ISSUER5280);
    CHECK((mutant_parsed.seen & WEBPKI_EXT_BASIC_CONSTRAINTS_CRITICAL) != 0);
    CHECK(webpki_web_profile_holds(&mutant_parsed, ISSUER5280) == 1);
    size_t n = with_extension(base_issuer, base_issuer_len, oid_bc, bc_ca_noncritical,
                              sizeof bc_ca_noncritical);
    EXPECT_OK(mutant, n, ISSUER5280);
    CHECK((mutant_parsed.seen & WEBPKI_EXT_BASIC_CONSTRAINTS_CRITICAL) == 0);
    CHECK(mutant_parsed.is_ca == 1 && mutant_parsed.path_len == -1);
    CHECK(webpki_web_profile_holds(&mutant_parsed, ISSUER5280) == 0);
    EXPECT_UNSUPPORTED(mutant, n, WEBPKI_ARM_ISSUER);
    // pathLenConstraint 0, not critical.
    static const uint8_t bc_path0[] = {0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x08,
                                       0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00};
    EXPECT_OK(mutant,
              with_extension(base_issuer, base_issuer_len, oid_bc, bc_path0, sizeof bc_path0),
              ISSUER5280);
    CHECK(mutant_parsed.path_len == 0);
    // No basicConstraints, or one that asserts no cA (RFC 5280 §6.1.4 (k)).
    EXPECT_UNSUPPORTED(mutant, with_extension(base_issuer, base_issuer_len, oid_bc, NULL, 0),
                       ISSUER5280);
    static const uint8_t bc_not_ca[] = {0x30, 0x09, 0x06, 0x03, 0x55, 0x1d,
                                        0x13, 0x04, 0x02, 0x30, 0x00};
    EXPECT_UNSUPPORTED(
        mutant, with_extension(base_issuer, base_issuer_len, oid_bc, bc_not_ca, sizeof bc_not_ca),
        ISSUER5280);
    EXPECT_UNSUPPORTED(base_leaf, base_leaf_len, ISSUER5280);
}

// The issuer arm's keyUsage may be absent, and one that is present names
// keyCertSign (RFC 5280 §6.1.4 (n)).
static void test_rfc5280_issuer_key_usage(void) {
    size_t n = with_extension(base_issuer, base_issuer_len, oid_ku, NULL, 0);
    EXPECT_OK(mutant, n, ISSUER5280);
    CHECK((mutant_parsed.seen & WEBPKI_EXT_KEY_USAGE) == 0);
    CHECK(webpki_web_profile_holds(&mutant_parsed, ISSUER5280) == 0);
    EXPECT_UNSUPPORTED(mutant, n, WEBPKI_ARM_ISSUER);
    // digitalSignature alone.
    static const uint8_t ku_signature[] = {0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01,
                                           0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80};
    EXPECT_UNSUPPORTED(
        mutant,
        with_extension(base_issuer, base_issuer_len, oid_ku, ku_signature, sizeof ku_signature),
        ISSUER5280);
}

// The strict arms hold the web profile by their parse alone, so the call
// answers 1 for each of them whatever the seen bits hold.
static void test_web_profile_other_arms(void) {
    webpki_cert empty;
    memset(&empty, 0, sizeof empty);
    CHECK(webpki_web_profile_holds(&empty, WEBPKI_ARM_SERVER_LEAF) == 1);
    CHECK(webpki_web_profile_holds(&empty, WEBPKI_ARM_ISSUER) == 1);
    CHECK(webpki_web_profile_holds(&empty, WEBPKI_ARM_CLIENT_LEAF) == 1);
    CHECK(webpki_web_profile_holds(&empty, WEBPKI_ARM_CLIENT_ISSUER) == 1);
    CHECK(webpki_web_profile_holds(&empty, LEAF5280) == 0);
    CHECK(webpki_web_profile_holds(&empty, ISSUER5280) == 0);
    // The web issuer's bits without the critical one.
    empty.seen = WEBPKI_EXT_KEY_USAGE | WEBPKI_EXT_BASIC_CONSTRAINTS;
    CHECK(webpki_web_profile_holds(&empty, ISSUER5280) == 0);
    empty.seen |= WEBPKI_EXT_BASIC_CONSTRAINTS_CRITICAL;
    CHECK(webpki_web_profile_holds(&empty, ISSUER5280) == 1);
    // The web leaf's bits, each one missing in turn.
    uint8_t leaf = WEBPKI_EXT_KEY_USAGE | WEBPKI_EXT_EXT_KEY_USAGE | WEBPKI_EXT_SAN;
    for (uint8_t bit = 1; bit <= WEBPKI_EXT_SAN; bit = (uint8_t)(bit << 1)) {
        empty.seen = (uint8_t)(leaf & ~bit);
        CHECK(webpki_web_profile_holds(&empty, LEAF5280) == ((leaf & bit) == 0));
    }
}

static void test_rfc5280_arm_mutants(void) {
    test_rfc5280_leaf_absent();
    test_rfc5280_leaf_present();
    test_rfc5280_issuer_constraints();
    test_rfc5280_issuer_key_usage();
    test_web_profile_other_arms();
}

#undef LEAF5280
#undef ISSUER5280

#endif
