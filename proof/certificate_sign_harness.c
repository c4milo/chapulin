// Proves: ch_certificate_sign (certificate_sign.c, over
// certificate_write.c) is memory safe and free of UB over any CPU value,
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
// webpki_time.c are stubs in this file that answer any verdict within their
// contracts, SHA-256 is harness.h's, and the writer's calls keep buf.h's
// contract with the copy left out, as in certificate_request_harness.c. The
// certificate_sign_read and webpki_write_time harnesses prove the readers
// and the dates. bin/certificate_sign_test holds the bytes to OpenSSL's.
#define CH_PROOF_STUB_SHA256
#include "harness.h"

#include "certificate_sign.c"
#include "certificate_write.c"

#define NAME_MAX_HERE 5
#define SUBJECT_MAX_HERE 6
#define KEY_IDENTIFIER_MAX_HERE 4
#define AUTHORITY_HERE (SUBJECT_MAX_HERE + KEY_IDENTIFIER_MAX_HERE)

uint64_t nondet_u64(void);

static uint32_t caller_cpu;
static uint8_t caller_purpose;
static int key_ok;
static int authority_ok;
static int request_ok;
static uint64_t issuer_end;
static int authority_reads;
static int signatures;
static int signer_verdict;
static uint8_t issuer_bytes[AUTHORITY_HERE];
static uint8_t request_point[P256_POINT_LEN];

void wb_init(wbuf *w, uint8_t *p, size_t cap) {
    __CPROVER_assert(__CPROVER_w_ok(p, cap), "wb_init: the buffer is writable");
    *w = (wbuf){.p = p, .cap = cap, .len = 0, .err = 0};
}

static void wb_move(wbuf *w, size_t n) {
    if (w->err || n > w->cap - w->len) {
        w->err = 1;
        return;
    }
    w->len += n;
}

void wb_u8(wbuf *w, uint8_t v) {
    (void)v;
    wb_move(w, 1);
}

void wb_u16(wbuf *w, uint16_t v) {
    (void)v;
    wb_move(w, 2);
}

void wb_bytes(wbuf *w, const uint8_t *src, size_t n) {
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(src, n), "wb_bytes: the source is readable");
    wb_move(w, n);
}

void sha256_of_hw(const uint8_t *in, size_t n, uint8_t out[SHA256_LEN]) {
    sha256_of(in, n, out);
}

int p256_ecdh_keygen_cpu(uint32_t cpu, uint8_t widemul, const uint8_t draw[P256_SCALAR_LEN],
                         uint8_t priv[P256_SCALAR_LEN], uint8_t pub[P256_POINT_LEN]) {
    __CPROVER_assert(cpu == caller_cpu && widemul == widemul_of_cpu(cpu), "the caller's value");
    __CPROVER_assert(__CPROVER_r_ok(draw, P256_SCALAR_LEN), "the key is readable");
    fill_nondet(priv, P256_SCALAR_LEN);
    fill_nondet(pub, P256_POINT_LEN);
    key_ok = nondet_u8() & 1;
    return key_ok;
}

int p256_sign_hedged_cpu(uint32_t cpu, const uint8_t priv[P256_PRIV_LEN],
                         const uint8_t msg_hash[32], const uint8_t noise[P256_NOISE_LEN],
                         uint8_t *sig, size_t cap, size_t *sig_len) {
    __CPROVER_assert(cpu == caller_cpu, "the signer runs under the caller's value");
    __CPROVER_assert(__CPROVER_r_ok(priv, P256_PRIV_LEN) && __CPROVER_r_ok(msg_hash, 32),
                     "the key and the digest are readable");
    __CPROVER_assert(cap == P256_SIG_MAX && __CPROVER_w_ok(sig, cap),
                     "the buffer is a signature's");
    uint8_t any = 0;
    for (int i = 0; i < P256_NOISE_LEN; i++) {
        any |= noise[i];
    }
    __CPROVER_assert(any != 0, "the signer gets a noise that is not zeros");
    signatures++;
    signer_verdict = nondet_u8() & 1;
    if (signer_verdict) {
        fill_nondet(sig, cap);
        *sig_len = nondet_size_t();
        __CPROVER_assume(*sig_len >= 8 && *sig_len <= P256_SIG_MAX);
    }
    return signer_verdict;
}

int certificate_read_authority(const uint8_t *authority, size_t authority_len, uint8_t purpose,
                               const uint8_t point[P256_POINT_LEN], certificate_issuer *issuer) {
    __CPROVER_assert(authority != NULL && authority_len == AUTHORITY_HERE, "the caller's bytes");
    __CPROVER_assert(purpose == caller_purpose, "the authority is read for the caller's purpose");
    __CPROVER_assert(key_ok && __CPROVER_r_ok(point, P256_POINT_LEN), "the point of a usable key");
    authority_reads++;
    authority_ok = nondet_u8() & 1;
    if (authority_ok) {
        issuer->subject.bytes = issuer_bytes;
        issuer->subject.len = nondet_size_t();
        issuer->key_identifier.bytes = issuer_bytes + SUBJECT_MAX_HERE;
        issuer->key_identifier.len = nondet_size_t();
        issuer_end = nondet_u64();
        issuer->not_after = issuer_end;
        __CPROVER_assume(issuer->subject.len > 2 && issuer->subject.len <= SUBJECT_MAX_HERE);
        __CPROVER_assume(issuer->key_identifier.len >= 1 &&
                         issuer->key_identifier.len <= KEY_IDENTIFIER_MAX_HERE);
    }
    return authority_ok;
}

int certificate_read_request(uint32_t cpu, const uint8_t *request, size_t request_len,
                             const uint8_t **point) {
    __CPROVER_assert(cpu == caller_cpu, "the request is checked under the caller's value");
    __CPROVER_assert(request != NULL && request_len == 1, "the caller's bytes");
    request_ok = nondet_u8() & 1;
    *point = request_ok ? request_point : NULL;
    return request_ok;
}

static uint64_t last_packed;

uint64_t webpki_pack_seconds(uint64_t now_seconds) {
    __CPROVER_assert(now_seconds <= WEBPKI_SECONDS_MAX, "no date is clamped");
    last_packed = nondet_u64();
    return last_packed;
}

size_t webpki_time_len(uint64_t packed) {
    return packed < 20500101000000 ? 15 : 17;
}

void webpki_write_time(wbuf *w, uint64_t packed) {
    wb_move(w, webpki_time_len(packed));
}

// The buffer for any issuer and any name the call takes: the Name and the key
// identifier are two parts of the authority's certificate.
static void len_max_holds_every_certificate(void) {
    certificate_parts parts;
    size_t authority_len = nondet_size_t();
    parts.issuer.subject.len = nondet_size_t();
    parts.issuer.key_identifier.len = nondet_size_t();
    parts.name.len = nondet_size_t();
    parts.not_before = nondet_u64();
    parts.not_after = nondet_u64();
    __CPROVER_assume(authority_len <= CH_CERTIFICATE_AUTHORITY_LEN_MAX);
    __CPROVER_assume(parts.issuer.subject.len <= authority_len &&
                     parts.issuer.key_identifier.len <= authority_len - parts.issuer.subject.len);
    __CPROVER_assume(parts.name.len <= CH_DNS_NAME_LEN_MAX);
    certificate_lengths n = measure(&parts);
    size_t body = certificate_body_len(n.info, P256_SIG_MAX);
    __CPROVER_assert(body < 65536, "a length field of two bytes holds each length");
    __CPROVER_assert(certificate_element_len(body) <=
                         CH_CERTIFICATE_LEN_MAX(authority_len, parts.name.len),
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
    caller_purpose = nondet_u8();
    order.purpose = caller_purpose;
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
