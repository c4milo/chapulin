// Proves: ch_ca_certificate_sign (ca_certificate_sign.c, over
// tbs_certificate.c and certificate_write.c) is memory safe and free of UB
// over any CPU value, key, noise, serial, dates and buffer, a name of up to 5
// bytes and any issuer the harness's bounds hold, each pointer NULL or not.
// And that it keeps what certificate_request.h states:
// - with no request and no authority it reads neither, and signs a root;
// - with both it reads the authority for a server and for a client, and
//   signs only when both readers took theirs, the issuer's pathLenConstraint
//   is not 0 and the authority's certificate does not end first;
// - with one of the two alone it answers CH_EINVAL;
// - it answers CH_ECAP only when the buffer is below
//   CH_CA_CERTIFICATE_LEN_MAX;
// - it signs once, under the caller's CPU value and key, and the signer
//   never gets a noise of zeros;
// - *der_len is 0 on each refusal and at most der_cap on CH_OK, and the
//   writer never passes der_cap;
// - CH_CA_CERTIFICATE_LEN_MAX holds the certificate for any name, a root's
//   and an intermediate's under any authority certificate the call takes.
//
// The stubs are certificate_sign_stubs.h's, and SHA-256 is harness.h's. The
// writer's stub copies nothing, so the two names compare in either way, and
// bin/ca_certificate_sign_test holds that rule and the bytes.
#define CH_PROOF_STUB_SHA256
#include "harness.h"

#include "ca_certificate_sign.c"
#include "certificate_write.c"
#include "tbs_certificate.c"

#define NAME_MAX_HERE 5
// As long as the subject this file writes for a name of NAME_MAX_HERE bytes.
#define SUBJECT_MAX_HERE (SUBJECT_MAX - CH_CA_NAME_LEN_MAX + NAME_MAX_HERE)
#define AUTHORITY_READS_MAX 2
#include "certificate_sign_stubs.h"

// The buffer for any name and any issuer the call takes. The issuer's Name
// and the key identifier are two parts of the authority's certificate, and a
// root's issuer is its own subject.
static void len_max_holds_every_certificate(void) {
    uint8_t text[CH_CA_NAME_LEN_MAX];
    size_t text_len = nondet_size_t();
    __CPROVER_assume(text_len <= sizeof text);
    uint8_t subject[SUBJECT_MAX];
    tbs_certificate tbs;
    tbs.subject = write_subject(subject, text, text_len);
    tbs.extensions.len = EXTENSIONS_LEN;
    tbs.not_before = nondet_u64();
    tbs.not_after = nondet_u64();
    size_t authority_len = nondet_size_t();
    if (nondet_u8() & 1) {
        authority_len = 0;
        tbs.issuer.len = tbs.subject.len;
        tbs.authority_key_identifier.len = 0;
    } else {
        tbs.issuer.len = nondet_size_t();
        tbs.authority_key_identifier.len = nondet_size_t();
        __CPROVER_assume(authority_len <= CH_CERTIFICATE_AUTHORITY_LEN_MAX);
        __CPROVER_assume(tbs.issuer.len <= authority_len &&
                         tbs.authority_key_identifier.len <= authority_len - tbs.issuer.len);
    }
    tbs_lengths n = measure(&tbs);
    size_t body = certificate_body_len(n.info, P256_SIG_MAX);
    __CPROVER_assert(body < 65536, "a length field of two bytes holds each length");
    __CPROVER_assert(certificate_element_len(body) <= CH_CA_CERTIFICATE_LEN_MAX(authority_len),
                     "the buffer holds the longest certificate");
}

int main(void) {
    len_max_holds_every_certificate();

    uint8_t request[1];
    uint8_t authority[AUTHORITY_HERE];
    uint8_t priv[P256_PRIV_LEN];
    uint8_t noise[P256_NOISE_LEN];
    uint8_t serial[CH_CERTIFICATE_SERIAL_LEN];
    uint8_t name[NAME_MAX_HERE];
    uint8_t der[CH_CA_CERTIFICATE_LEN_MAX(AUTHORITY_HERE)];
    fill_nondet(priv, sizeof priv);
    fill_nondet(noise, sizeof noise);
    fill_nondet(serial, sizeof serial);
    fill_nondet(name, sizeof name);
    ch_ca_certificate_order order;
    order.request = nondet_u8() & 1 ? request : NULL;
    order.request_len = sizeof request;
    order.authority = nondet_u8() & 1 ? authority : NULL;
    order.authority_len = sizeof authority;
    order.authority_priv = nondet_u8() & 1 ? priv : NULL;
    order.noise = nondet_u8() & 1 ? noise : NULL;
    order.serial = nondet_u8() & 1 ? serial : NULL;
    order.common_name = nondet_u8() & 1 ? name : NULL;
    order.common_name_len = nondet_size_t();
    __CPROVER_assume(order.common_name_len <= sizeof name ||
                     order.common_name_len > CH_CA_NAME_LEN_MAX);
    order.not_before = nondet_u64();
    order.not_after = nondet_u64();
    purposes[0] = CH_CERTIFICATE_PURPOSE_SERVER;
    purposes[1] = CH_CERTIFICATE_PURPOSE_CLIENT;
    size_t cap = nondet_size_t();
    __CPROVER_assume(cap <= sizeof der);
    size_t der_len = nondet_size_t();
    caller_cpu = nondet_u32();
    const ch_ca_certificate_order *order_or_null = nondet_u8() & 1 ? &order : NULL;

    int rc = ch_ca_certificate_sign(caller_cpu, order_or_null, der, cap, &der_len);

    int inputs_ok = cpu_value_ok(caller_cpu) && order_or_null != NULL &&
                    (order.request == NULL) == (order.authority == NULL) &&
                    order.authority_priv != NULL && order.noise != NULL && order.serial != NULL &&
                    common_name_ok(order.common_name, order.common_name_len) &&
                    order.not_before < order.not_after && order.not_after <= WEBPKI_SECONDS_MAX &&
                    certificate_random_ok(noise, sizeof noise) &&
                    certificate_random_ok(serial, sizeof serial);
    int root = order.request == NULL;
    // The last call of webpki_pack_seconds packed not_after.
    int issuer_taken = authority_reads == 2 && authority_ok && request_ok && issuer_path_len != 0 &&
                       last_packed <= issuer_end;
    int taken = inputs_ok && key_ok && (root || issuer_taken);
    __CPROVER_assert(rc == CH_OK || rc == CH_ECAP || rc == CH_EINVAL, "one of its three codes");
    __CPROVER_assert((authority_reads != 0) == (inputs_ok && key_ok && !root),
                     "it reads the authority for an intermediate whose own rules hold");
    __CPROVER_assert(signatures <= 1 && (signatures == 0 || taken),
                     "one signature, for what both readers took");
    __CPROVER_assert(rc != CH_OK || (signatures == 1 && signer_verdict), "CH_OK is a signature");
    __CPROVER_assert(!root || !inputs_ok || !key_ok || rc != CH_EINVAL || signatures == 1,
                     "a root is refused by the signer alone");
    __CPROVER_assert(rc != CH_ECAP || (taken && signatures == 0 &&
                                       cap < CH_CA_CERTIFICATE_LEN_MAX(root ? 0 : AUTHORITY_HERE)),
                     "the header's space always fits");
    __CPROVER_assert(rc == CH_OK ? der_len != 0 && der_len <= cap : der_len == 0,
                     "the length is the certificate's, or 0");
    return 0;
}
