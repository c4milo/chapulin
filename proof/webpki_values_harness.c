// Proves: webpki_values_ok (webpki_values.c, docs/decisions.md 262) is
// memory safe and free of UB over any certificate of up to CERT_MAX
// bytes, and keeps its contract in webpki.h:
//
//   - it answers 1 or 0;
//   - it answers 1 exactly when every reader it called passed: the read
//     of the fields, both Names, the key, each step of the list of
//     extensions and each extension's value;
//   - on 1 it held each extension that the list gave to the value check,
//     once, with that extension's own extnID and value;
//   - its loop over the extensions ends.
//
// Layered. The five readers are stubs that assert what the call passes
// them and answer any result that their own harnesses prove:
//
//   - x509_fields_read_uncompared (x509_fields): CH_EPROTO, or CH_OK with
//     the issuer, the subject, the key and the extensions inside the
//     caller's bytes;
//   - x509_extension_name and x509_extension_value_ok (the
//     x509_extension_* harnesses): either verdict over bytes they may
//     read;
//   - x509_public_key_read (x509_keys): CH_OK or CH_EPROTO;
//   - x509_extension_next (x509_fields): 0 exactly for a list of no byte,
//     CH_EPROTO with the list as it was, or 1 with the list two bytes
//     shorter or more and the item's ranges in the bytes it took.
//
// Bounds. CERT_MAX is 16 bytes: each extension takes two bytes or more,
// so the list holds up to 8, and the unwindset bounds the loop at 10.
// bin/x509_fields_test holds the call on whole certificates.
#include "harness.h"

#include "webpki.h"
#include "x509_extension_check.h"
#include "x509_fields_read.h"

#define CERT_MAX 16
// The least TLV: a tag byte and a length byte.
#define TLV_LEN_MIN 2

static uint8_t cert[CERT_MAX];
static size_t cert_len;
// Whether every reader the call made passed, the extensions the list gave,
// the values the check read, and the last extension the list gave.
static int every_reader_passed = 1;
static size_t extensions_taken;
static size_t values_checked;
static ch_x509_extension last_taken;

static int readable(const ch_x509_range *range) {
    return range->len == 0 || __CPROVER_r_ok(range->bytes, range->len);
}

// A range of any length at any offset inside [base, base + n).
static void range_inside(ch_x509_range *range, const uint8_t *base, size_t n) {
    size_t off = nondet_size_t();
    size_t len = nondet_size_t();
    __CPROVER_assume(len <= n && off <= n - len);
    range->bytes = base + off;
    range->len = len;
}

// A verdict of a stub: either answer, and a refusal is recorded.
static int verdict(void) {
    int passed = (int)(nondet_u8() & 1U);
    if (!passed) {
        every_reader_passed = 0;
    }
    return passed;
}

int x509_fields_read_uncompared(const uint8_t *der, size_t der_len, ch_x509_fields *fields) {
    __CPROVER_assert(der == cert && der_len == cert_len, "read stub: the caller's certificate");
    __CPROVER_assert(__CPROVER_w_ok(fields, sizeof *fields), "read stub: the fields are writable");
    if (!verdict()) {
        return CH_EPROTO;
    }
    range_inside(&fields->issuer, der, der_len);
    range_inside(&fields->subject, der, der_len);
    range_inside(&fields->public_key_info, der, der_len);
    range_inside(&fields->extensions, der, der_len);
    return CH_OK;
}

int x509_extension_name(const ch_x509_range *name) {
    __CPROVER_assert(readable(name), "name stub: the Name is readable");
    return verdict();
}

int x509_public_key_read(const ch_x509_range *public_key_info, ch_x509_public_key *key) {
    __CPROVER_assert(readable(public_key_info), "key stub: the key is readable");
    __CPROVER_assert(__CPROVER_w_ok(key, sizeof *key), "key stub: the result is writable");
    return verdict() ? CH_OK : CH_EPROTO;
}

int x509_extension_next(ch_x509_range *rest, ch_x509_extension *extension) {
    __CPROVER_assert(readable(rest), "next stub: the list is readable");
    __CPROVER_assert(__CPROVER_w_ok(extension, sizeof *extension),
                     "next stub: the extension is writable");
    if (rest->len == 0) {
        return 0;
    }
    if (!verdict()) {
        return CH_EPROTO;
    }
    size_t taken = nondet_size_t();
    __CPROVER_assume(taken >= TLV_LEN_MIN && taken <= rest->len);
    range_inside(&extension->id, rest->bytes, taken);
    range_inside(&extension->value, rest->bytes, taken);
    extension->critical = nondet_u8() & 1U;
    rest->bytes += taken;
    rest->len -= taken;
    extensions_taken++;
    last_taken = *extension;
    return 1;
}

int x509_extension_value_ok(const uint8_t *id, size_t id_len, const uint8_t *value,
                            size_t value_len) {
    __CPROVER_assert(id == last_taken.id.bytes && id_len == last_taken.id.len &&
                         value == last_taken.value.bytes && value_len == last_taken.value.len,
                     "value stub: the extension the list gave last");
    __CPROVER_assert(values_checked + 1 == extensions_taken,
                     "value stub: one check for each extension");
    values_checked++;
    return verdict();
}

int main(void) {
    fill_nondet(cert, sizeof cert);
    cert_len = nondet_size_t();
    __CPROVER_assume(cert_len <= CERT_MAX);
    int ok = webpki_values_ok(cert, cert_len);
    __CPROVER_assert(ok == 0 || ok == 1, "values: 1 or 0");
    __CPROVER_assert(ok == every_reader_passed, "values: 1 exactly when every reader passed");
    __CPROVER_assert(!ok || values_checked == extensions_taken,
                     "values: each extension of the list took the value check");
    return 0;
}
