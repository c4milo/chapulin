// Proves: ch_certificate_sign (certificate_sign.c, over tbs_certificate.c
// and certificate_write.c) is memory safe and free of UB over any CPU value,
// key, noise, serial, dates, purpose and buffer, a name of up to 5 bytes
// and any issuer the harness's bounds hold, each pointer NULL or not. And
// that it keeps
// what certificate_request.h states:
// - it reads the authority and the request only for an order whose own
//   rules hold, and signs only when both readers took theirs and the
//   authority's certificate does not end first;
// - it answers CH_EINVAL for each input the header names, and CH_ECAP only
//   when the buffer is below CH_CERTIFICATE_LEN_MAX;
// - it signs once, under the caller's CPU value and key, and a noise of
//   zeros never reaches the signer;
// - *der_len is 0 on each refusal and at most der_cap on CH_OK, and the
//   writer never passes der_cap;
// - CH_CERTIFICATE_LEN_MAX holds the certificate for any name under any
//   authority certificate the call takes.
//
// The two readers, the key pair, the signer and the three calls of
// webpki_time.c are the stubs of certificate_sign_stubs.h, SHA-256 is harness.h's, and the writer's
// calls keep buf.h's contract with the copy left out, as in certificate_request_harness.c. The
// certificate_sign_read and webpki_write_time harnesses prove the readers
// and the dates. bin/certificate_sign_test holds the bytes to OpenSSL's.
#define CH_PROOF_STUB_SHA256
#include "harness.h"

#include "certificate_sign.c"
#include "certificate_write.c"
#include "tbs_certificate.c"

#define NAME_MAX_HERE 5
#define SUBJECT_MAX_HERE 6
#define AUTHORITY_READS_MAX 1
#include "certificate_sign_stubs.h"

// The buffer for any issuer and any name the call takes: the Name and the key
// identifier are two parts of the authority's certificate.
static void len_max_holds_every_certificate(void) {
    uint8_t text[CH_DNS_NAME_LEN_MAX];
    ch_dns_name name = {.name = text, .len = nondet_size_t()};
    __CPROVER_assume(name.len <= sizeof text);
    uint8_t extensions[EXTENSIONS_MAX];
    wbuf w;
    wb_init(&w, extensions, sizeof extensions);
    write_leaf_extensions(&w, nondet_u8(), &name);
    __CPROVER_assert(!w.err, "EXTENSIONS_MAX holds the extensions of any name");

    tbs_certificate tbs;
    size_t authority_len = nondet_size_t();
    tbs.issuer.len = nondet_size_t();
    tbs.authority_key_identifier.len = nondet_size_t();
    tbs.subject.len = sizeof EMPTY_SUBJECT;
    tbs.extensions.len = w.len;
    tbs.not_before = nondet_u64();
    tbs.not_after = nondet_u64();
    __CPROVER_assume(authority_len <= CH_CERTIFICATE_AUTHORITY_LEN_MAX);
    __CPROVER_assume(tbs.issuer.len <= authority_len &&
                     tbs.authority_key_identifier.len <= authority_len - tbs.issuer.len);
    tbs_lengths n = measure(&tbs);
    size_t body = certificate_body_len(n.info, P256_SIG_MAX);
    __CPROVER_assert(body < 65536, "a length field of two bytes holds each length");
    __CPROVER_assert(certificate_element_len(body) <=
                         CH_CERTIFICATE_LEN_MAX(authority_len, name.len),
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
    uint8_t der[CH_CERTIFICATE_LEN_MAX(AUTHORITY_HERE, NAME_MAX_HERE)];
    fill_nondet(priv, sizeof priv);
    fill_nondet(noise, sizeof noise);
    fill_nondet(serial, sizeof serial);
    fill_nondet(name, sizeof name);
    ch_certificate_order order;
    order.request = nondet_u8() & 1 ? request : NULL;
    order.request_len = sizeof request;
    order.authority = nondet_u8() & 1 ? authority : NULL;
    order.authority_len = sizeof authority;
    order.authority_priv = nondet_u8() & 1 ? priv : NULL;
    order.noise = nondet_u8() & 1 ? noise : NULL;
    order.serial = nondet_u8() & 1 ? serial : NULL;
    order.name.name = nondet_u8() & 1 ? name : NULL;
    order.name.len = nondet_size_t();
    __CPROVER_assume(order.name.len <= sizeof name || order.name.len > CH_DNS_NAME_LEN_MAX);
    order.not_before = nondet_u64();
    order.not_after = nondet_u64();
    order.purpose = nondet_u8();
    purposes[0] = order.purpose;
    size_t cap = nondet_size_t();
    __CPROVER_assume(cap <= sizeof der);
    size_t der_len = nondet_size_t();
    caller_cpu = nondet_u32();
    const ch_certificate_order *order_or_null = nondet_u8() & 1 ? &order : NULL;

    int rc = ch_certificate_sign(caller_cpu, order_or_null, der, cap, &der_len);

    int inputs_ok =
        cpu_value_ok(caller_cpu) && order_or_null != NULL && order.request != NULL &&
        order.authority != NULL && order.authority_priv != NULL && order.noise != NULL &&
        order.serial != NULL && certificate_name_ok(&order.name) &&
        order.not_before < order.not_after && order.not_after <= WEBPKI_SECONDS_MAX &&
        order.purpose <= CH_CERTIFICATE_PURPOSE_CLIENT &&
        certificate_random_ok(noise, sizeof noise) && certificate_random_ok(serial, sizeof serial);
    // The last call of webpki_pack_seconds packed not_after.
    int taken = inputs_ok && key_ok && authority_ok && request_ok && last_packed <= issuer_end;
    __CPROVER_assert(rc == CH_OK || rc == CH_ECAP || rc == CH_EINVAL, "one of its three codes");
    __CPROVER_assert(authority_reads == (inputs_ok && key_ok),
                     "it reads the authority for an order whose own rules hold");
    __CPROVER_assert(signatures <= 1 && (signatures == 0 || taken),
                     "one signature, for what both readers took");
    __CPROVER_assert(rc != CH_OK || (signatures == 1 && signer_verdict), "CH_OK is a signature");
    __CPROVER_assert(rc != CH_ECAP ||
                         (taken && signatures == 0 &&
                          cap < CH_CERTIFICATE_LEN_MAX(AUTHORITY_HERE, order.name.len)),
                     "the header's space always fits");
    __CPROVER_assert(rc == CH_OK ? der_len != 0 && der_len <= cap : der_len == 0,
                     "the length is the certificate's, or 0");
    return 0;
}
