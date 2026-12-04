// The cases of ch_x509_extension_value_check (docs/decisions.md 261):
// the identifiers of the extensions the call knows, the shape of a case,
// and the run that holds the call to each case. A case is an extension's
// value built by hand, with the verdict RFC 5280, RFC 3779 or RFC 3820
// gives it. Each value the call takes is also refused when it is cut at
// any byte or has a byte after it, unless the call does not know its
// identifier. Included by test/x509_fields_test.c.
#ifndef CH_TEST_X509_FIELDS_EXTENSIONS_H
#define CH_TEST_X509_FIELDS_EXTENSIONS_H

// The longest value a case holds.
#define EXTENSION_VALUE_MAX 64

// subjectAltName, 2.5.29.17.
static const uint8_t ext_id_subject_alt_name[] = {0x55, 0x1d, 0x11};
// issuerAltName, 2.5.29.18.
static const uint8_t ext_id_issuer_alt_name[] = {0x55, 0x1d, 0x12};
// authorityInfoAccess, 1.3.6.1.5.5.7.1.1.
static const uint8_t ext_id_authority_info_access[] = {0x2b, 0x06, 0x01, 0x05,
                                                       0x05, 0x07, 0x01, 0x01};
// subjectInfoAccess, 1.3.6.1.5.5.7.1.11.
static const uint8_t ext_id_subject_info_access[] = {0x2b, 0x06, 0x01, 0x05,
                                                     0x05, 0x07, 0x01, 0x0b};
// nameConstraints, 2.5.29.30.
static const uint8_t ext_id_name_constraints[] = {0x55, 0x1d, 0x1e};
// cRLDistributionPoints, 2.5.29.31.
static const uint8_t ext_id_distribution_points[] = {0x55, 0x1d, 0x1f};
// freshestCRL, 2.5.29.46.
static const uint8_t ext_id_freshest_crl[] = {0x55, 0x1d, 0x2e};
// subjectKeyIdentifier, 2.5.29.14.
static const uint8_t ext_id_subject_key_identifier[] = {0x55, 0x1d, 0x0e};
// authorityKeyIdentifier, 2.5.29.35.
static const uint8_t ext_id_authority_key_identifier[] = {0x55, 0x1d, 0x23};
// keyUsage, 2.5.29.15.
static const uint8_t ext_id_key_usage[] = {0x55, 0x1d, 0x0f};
// basicConstraints, 2.5.29.19.
static const uint8_t ext_id_basic_constraints[] = {0x55, 0x1d, 0x13};
// extKeyUsage, 2.5.29.37.
static const uint8_t ext_id_extended_key_usage[] = {0x55, 0x1d, 0x25};
// certificatePolicies, 2.5.29.32.
static const uint8_t ext_id_certificate_policies[] = {0x55, 0x1d, 0x20};
// policyMappings, 2.5.29.33.
static const uint8_t ext_id_policy_mappings[] = {0x55, 0x1d, 0x21};
// policyConstraints, 2.5.29.36.
static const uint8_t ext_id_policy_constraints[] = {0x55, 0x1d, 0x24};
// inhibitAnyPolicy, 2.5.29.54.
static const uint8_t ext_id_inhibit_any_policy[] = {0x55, 0x1d, 0x36};
// subjectDirectoryAttributes, 2.5.29.9.
static const uint8_t ext_id_directory_attributes[] = {0x55, 0x1d, 0x09};
// id-pe-ipAddrBlocks, 1.3.6.1.5.5.7.1.7.
static const uint8_t ext_id_address_blocks[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x07};
// id-pe-autonomousSysIds, 1.3.6.1.5.5.7.1.8.
static const uint8_t ext_id_as_identifiers[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x08};
// proxyCertInfo, 1.3.6.1.5.5.7.1.14.
static const uint8_t ext_id_proxy_certificate_info[] = {0x2b, 0x06, 0x01, 0x05,
                                                        0x05, 0x07, 0x01, 0x0e};
// Netscape's nsCertType, 2.16.840.1.113730.1.1.
static const uint8_t ext_id_netscape_certificate_type[] = {0x60, 0x86, 0x48, 0x01, 0x86,
                                                           0xf8, 0x42, 0x01, 0x01};
// 2.5.29.99, which no RFC defines.
static const uint8_t ext_id_unknown[] = {0x55, 0x1d, 0x63};

typedef struct {
    const uint8_t *id;
    size_t id_len;
    uint8_t value[EXTENSION_VALUE_MAX];
    size_t len;
    int ok;
} extension_case;

// An identifier's bytes and length, for a case.
#define EXT(name) ext_id_##name, sizeof ext_id_##name

static int extension_check(const uint8_t *id, size_t id_len, const uint8_t *value, size_t len) {
    ch_x509_extension extension = {
        .critical = 0, .id = {id,    id_len},
             .value = {value, len   }
    };
    return ch_x509_extension_value_check(&extension);
}

static int extension_known(const extension_case *c) {
    return !(c->id_len == sizeof ext_id_unknown &&
             memcmp(c->id, ext_id_unknown, sizeof ext_id_unknown) == 0);
}

// A value the call takes, cut at each byte and with a byte after it.
static void extension_cuts_hold(const extension_case *c) {
    uint8_t longer[EXTENSION_VALUE_MAX + 1];
    for (size_t n = 0; n < c->len; n++) {
        CHECK(extension_check(c->id, c->id_len, c->value, n) == CH_EPROTO);
    }
    memcpy(longer, c->value, c->len);
    longer[c->len] = 0;
    CHECK(extension_check(c->id, c->id_len, longer, c->len + 1) == CH_EPROTO);
}

static void extension_cases_hold(const extension_case *cases, size_t count) {
    for (size_t i = 0; i < count; i++) {
        const extension_case *c = &cases[i];
        int want = c->ok ? CH_OK : CH_EPROTO;
        int got = extension_check(c->id, c->id_len, c->value, c->len);
        CHECK(got == want);
        if (got != want) {
            printf("FAIL x509_fields: extension case %zu gave %d\n", i, got);
        }
        if (c->ok && extension_known(c)) {
            extension_cuts_hold(c);
        }
    }
}

// The call refuses a NULL extension, and a NULL pointer under a length
// that is not 0, with CH_EINVAL. An empty identifier is one the call does
// not know, and an empty value of a known identifier is not DER.
static void extension_refusals_hold(void) {
    static const uint8_t value[] = {0x30, 0x00};
    CHECK(ch_x509_extension_value_check(NULL) == CH_EINVAL);
    CHECK(extension_check(NULL, 1, value, sizeof value) == CH_EINVAL);
    CHECK(extension_check(ext_id_basic_constraints, sizeof ext_id_basic_constraints, NULL, 1) ==
          CH_EINVAL);
    CHECK(extension_check(NULL, 0, value, sizeof value) == CH_OK);
    CHECK(extension_check(NULL, 0, NULL, 0) == CH_OK);
    CHECK(extension_check(ext_id_basic_constraints, sizeof ext_id_basic_constraints, NULL, 0) ==
          CH_EPROTO);
    CHECK(extension_check(ext_id_basic_constraints, sizeof ext_id_basic_constraints, value,
                          sizeof value) == CH_OK);
}

#endif // CH_TEST_X509_FIELDS_EXTENSIONS_H
