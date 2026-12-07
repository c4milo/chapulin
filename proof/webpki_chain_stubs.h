// Four stubs of webpki_chain_harness.c that keep no state. The two
// hostname readers keep the contracts that webpki_san and
// webpki_common_name prove, and ct_memeq the one the ct harness proves.
// The web profile's check of one certificate reads the certificate and
// answers either verdict. Each stub asserts that it can read its inputs.
// The harness includes this file before webpki.c.
#ifndef WEBPKI_CHAIN_STUBS_H
#define WEBPKI_CHAIN_STUBS_H

int webpki_match_san(const uint8_t *san, size_t san_len, const uint8_t *host, size_t host_len) {
#ifdef CH_PROOF_CLIENT_CHAIN
    __CPROVER_assert(0, "san stub: the walk over a client's chain matches no hostname");
#endif
    __CPROVER_assert(san == NULL || san_len == 0 || __CPROVER_r_ok(san, san_len),
                     "san stub: the GeneralNames is readable");
    __CPROVER_assert(host_len == 0 || __CPROVER_r_ok(host, host_len),
                     "san stub: the hostname is readable");
    return (int)(nondet_u8() & 1);
}

int webpki_match_common_name(const uint8_t *subject, size_t subject_len, const uint8_t *host,
                             size_t host_len) {
#ifdef CH_PROOF_CLIENT_CHAIN
    __CPROVER_assert(0, "common name stub: the walk over a client's chain matches no hostname");
#endif
    __CPROVER_assert(subject_len == 0 || __CPROVER_r_ok(subject, subject_len),
                     "common name stub: the subject Name is readable");
    __CPROVER_assert(host_len == 0 || __CPROVER_r_ok(host, host_len),
                     "common name stub: the hostname is readable");
    return (int)(nondet_u8() & 1);
}

int webpki_web_profile_holds(const webpki_cert *cert, int arm) {
    __CPROVER_assert(__CPROVER_r_ok(cert, sizeof *cert),
                     "web profile stub: the certificate is readable");
    __CPROVER_assert(arm >= WEBPKI_ARM_SERVER_LEAF && arm <= WEBPKI_ARM_ISSUER_RFC5280,
                     "web profile stub: one of the six arms");
    return (int)(nondet_u8() & 1);
}

// ct_memeq's contract (ct.h): it reads n bytes of each operand and
// answers whether they are equal. The ct harness proves the body.
uint32_t ct_memeq(const uint8_t *a, const uint8_t *b, size_t n) {
    __CPROVER_assert(n == 0 || (__CPROVER_r_ok(a, n) && __CPROVER_r_ok(b, n)),
                     "ct_memeq stub: both operands are readable");
    return nondet_u8() & 1;
}

#endif
