// Proves: webpki_match_common_name's walk over a subject Name
// (docs/decisions.md 296), in two parts, split the way webpki_san splits
// webpki_match_san.
//
// read_attribute, the static that reads one AttributeTypeAndValue — the
// SEQUENCE, the type's OID, the value's tag and length, the compare with
// id-at-commonName — is proven from ANY reader state over a SET content
// of up to CH_PROOF_SET_LEN bytes: any position, any length, either err
// value. When it returns 1, err is clear, the position moved forward by
// two or more bytes and never past the end, so the loop over a SET ends
// within half its length; the count of commonNames grew by 0 or 1; and a
// value it wrote lies inside the bytes it consumed. Induction over the
// attributes extends that to a SET of any length.
//
// webpki_match_common_name itself — the Name's SEQUENCE, its exact fill,
// the loop over the SETs and the loop over each SET's attributes, the
// count of one, the string types and the compare — is proven over any
// bytes of up to CH_PROOF_SUBJECT_LEN, against any host of up to
// CH_PROOF_HOST_LEN bytes. It answers 0 or 1. The call passes the value
// and the host to match_dns_name, which webpki_name proves at the real
// bounds, so the host stays short here, as in webpki_san.
//
// CONCRETE: real bodies, the real rbuf (buf.c) and the real DER readers
// (x509_der.c) on the command line, the file's full dependency closure.
#include "harness.h"

#include "webpki_name.c"

#ifndef CH_PROOF_SET_LEN
#define CH_PROOF_SET_LEN 256
#endif
#ifndef CH_PROOF_SUBJECT_LEN
#define CH_PROOF_SUBJECT_LEN 32
#endif
#ifndef CH_PROOF_HOST_LEN
#define CH_PROOF_HOST_LEN 16
#endif

static int inside(const uint8_t *outer, size_t outer_len, const uint8_t *inner, size_t inner_len) {
    return __CPROVER_same_object(inner, outer) && inner >= outer &&
           inner_len <= outer_len - (size_t)(inner - outer) && inner_len <= outer_len;
}

// One attribute from any reader state at CH_PROOF_SET_LEN.
static void one_attribute(void) {
    uint8_t content[CH_PROOF_SET_LEN];
    fill_nondet(content, sizeof content);
    size_t content_len = nondet_size_t();
    __CPROVER_assume(content_len <= sizeof content);
    rbuf set;
    rb_init(&set, content, content_len);
    set.off = nondet_size_t();
    __CPROVER_assume(set.off <= content_len);
    set.err = nondet_u8() & 1;
    size_t before = set.off;
    size_t count = nondet_size_t();
    __CPROVER_assume(count <= CH_PROOF_SET_LEN);
    size_t count_before = count;
    uint8_t other[1];
    const uint8_t *value = (nondet_u8() & 1) ? other : NULL;
    const uint8_t *value_before = value;
    size_t value_len = nondet_size_t();
    if (read_attribute(&set, &count, &value, &value_len)) {
        __CPROVER_assert(!set.err, "a read attribute leaves err clear");
        __CPROVER_assert(set.off >= before + 2,
                         "a read attribute moves the position by two or more");
        __CPROVER_assert(set.off <= set.len,
                         "a read attribute never moves the position past the end");
        __CPROVER_assert(count == count_before || count == count_before + 1,
                         "a read attribute counts one commonName at most");
        __CPROVER_assert(value == value_before ||
                             inside(content + before, set.off - before, value, value_len),
                         "a value it writes lies inside the bytes it consumed");
    }
}

// The whole reader over any subject Name bytes.
static void whole_name(void) {
    uint8_t subject[CH_PROOF_SUBJECT_LEN];
    fill_nondet(subject, sizeof subject);
    size_t subject_len = nondet_size_t();
    __CPROVER_assume(subject_len <= sizeof subject);
    uint8_t host[CH_PROOF_HOST_LEN];
    fill_nondet(host, sizeof host);
    size_t host_len = nondet_size_t();
    __CPROVER_assume(host_len <= sizeof host);
    int matched = webpki_match_common_name(subject, subject_len, host, host_len);
    __CPROVER_assert(matched == 0 || matched == 1, "match_common_name answers 0 or 1");
}

int main(void) {
    one_attribute();
    whole_name();
    return 0;
}
