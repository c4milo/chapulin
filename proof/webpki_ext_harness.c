// Proves: the TRUST=webpki extension walk (webpki_ext.c) is memory-safe
// and UB-free over any bytes, in six parts, split the way webpki_san
// splits the subjectAltName walk: a piece that reads one element is
// proven from any reader state at the real bound, and a loop over such
// pieces at the bound where its unrolled formula converges. The walk's
// statics are not replaceable from a harness (docs/proofs.md), so a
// composition proof unrolls every reader below it, which is what sets
// its bound. CH_PROOF_PARTS selects the parts by bit: this file's own
// launch line runs bits 1, 2, 4 and 32, and webpki_ext_one_harness.c and
// webpki_ext_walk_harness.c run bits 8 and 16.
//
// Bit 1. read_purpose, one KeyPurposeId of an extendedKeyUsage, from
// ANY reader state over up to CH_WEBPKI_EXT_TLV_MAX bytes: any position,
// any length, either err value. An entry it accepts leaves err clear
// and moves the position forward by three bytes or more and never past
// the end, which is why read_ext_key_usage's loop ends; *found only ever
// goes from 0 to 1, for either purpose the arms name. And x509_read_extension at this walk's
// CH_WEBPKI_EXT_TLV_MAX cap, from any reader state over one byte more:
// an accepted Extension leaves err clear, takes 7 to
// CH_WEBPKI_EXT_TLV_MAX bytes, and its extnID and extnValue lie inside
// them.
//
// Bit 2. read_basic_constraints over any extnValue of up to
// CH_WEBPKI_EXT_TLV_MAX bytes: cA is 0 or 1 and the pathLenConstraint
// -1 to 32767. read_subject_key_identifier and
// read_authority_key_identifier over any extnValue of up to the same
// bound answer 0 or 1.
//
// Bit 4. read_ext_key_usage whole over any extnValue of up to
// CH_PROOF_PURPOSES_LEN bytes, for either purpose: found is 0 or 1. With bit 1's
// contract for one entry, induction over the entries extends the
// loop's safety to any length.
//
// Bit 8. read_one_extension, one Extension judged, from ANY reader
// state over a list of up to CH_PROOF_ONE_LEN bytes, any value of the arm, and
// any walk state before it (any seen bits, is_ca, path_len and san). It
// returns CH_OK or CH_EPROTO. A refusal leaves the alert at the caller's
// ALERT_BAD_CERTIFICATE or sets ALERT_UNSUPPORTED_CERTIFICATE. An
// accepted extension leaves err clear and the alert untouched, consumes
// 7 to CH_WEBPKI_EXT_TLV_MAX bytes, the shortest Extension TLV and the
// cap, which is why the walk's loop ends, writes an extnID of 1 to 16
// bytes inside them, and adds at most one of the four seen bits, with
// WEBPKI_EXT_BASIC_CONSTRAINTS_CRITICAL beside basicConstraints' alone.
// When the extnID is subjectAltName's, seen holds its bit and san points
// inside the bytes it consumed; otherwise san is unchanged. When the
// extnID is basicConstraints', is_ca is set for the three issuer arms
// alone, path_len is -1 or a constraint up to 32767, and -1 on a leaf
// arm, and the two issuer arms of the web profile hold the critical bit
// (docs/decisions.md 296); otherwise is_ca and path_len are unchanged.
// values moves from WEBPKI_VALUES_HOLD to WEBPKI_VALUES_REFUSED or stays
// as it was.
//
// Bit 16. webpki_read_extensions whole — the [3] wrapper, the SEQUENCE
// and its length check, the loop and its count cap, the required bits —
// over any bytes of up to CH_PROOF_EXT_LEN, read from their first byte
// with err clear, under any value of the arm. On CH_OK, err is clear, the
// seen bits hold the arm's required extensions, is_ca is set for the
// three issuer arms alone, path_len is -1 on a leaf, the two issuer arms of
// the web profile saw a critical basicConstraints, and san is NULL or inside
// the bytes the call consumed, and not NULL on a server's leaf under the web
// profile. The RFC5280 issuer arm requires basicConstraints alone, and the
// RFC5280 leaf arm requires no extension (docs/decisions.md 296). A value
// that names no arm reads as a server's leaf, and values moves from WEBPKI_VALUES_HOLD to
// WEBPKI_VALUES_REFUSED or stays as it was. The reader starts at the buffer's start rather than
// in any state, because that formula converges at 48 bytes where the any-state one does not (run.sh
// records both), and 48 bytes hold the leaf's shortest accepted field, 47 bytes; the issuer's
// is 34.
//
// Bit 32. id_repeats over ANY table of the walk's extnIDs, of fewer than
// CH_WEBPKI_EXT_COUNT_MAX entries of up to 16 bytes each, and any extnID
// of up to 16 bytes: it answers 1 exactly when an entry holds the
// extnID's bytes, which is the rule the walk refuses a repeat by.
//
// CONCRETE: real bodies, the real rbuf (buf.c), the real DER readers
// (x509_der.c) and ct_memeq (ct.c) on the command line. One stub:
// x509_extension_value_ok, the check of an extension's value
// (docs/decisions.md 265), asserts that the extnID and the extnValue are
// readable and answers either verdict. Its own harnesses are the
// x509_extension lines.
//
// The three pieces of bits 1 and 2 read inputs of up to
// CH_WEBPKI_EXT_TLV_MAX bytes, one more for x509_read_extension, from
// heap objects of exactly their length, as in webpki_cert_key, so a
// piece reads no byte past the end of its input. CBMC gives each object
// unconstrained bytes. cbmc 6.11 gives each read at a symbolic offset
// into a fixed-size array clauses in proportion to the array's length,
// and these pieces read at offsets the reader's position and the length
// fields set. The shorter inputs of bits 4, 8 and 16 stay fixed arrays.
#include "harness.h"

#include <stdlib.h>
#include <string.h>

#include "webpki_ext.c"

int x509_extension_value_ok(const uint8_t *id, size_t id_len, const uint8_t *value,
                            size_t value_len) {
    __CPROVER_assert(id_len >= 1 && __CPROVER_r_ok(id, id_len), "value stub: extnID readable");
    __CPROVER_assert(value_len == 0 || __CPROVER_r_ok(value, value_len),
                     "value stub: extnValue readable");
    return nondet_u8() & 1;
}

// 1 when after is before, or before was WEBPKI_VALUES_HOLD and after is
// WEBPKI_VALUES_REFUSED: the one change the walk makes to values.
static int values_step(uint8_t before, uint8_t after) {
    return after == before || (before == WEBPKI_VALUES_HOLD && after == WEBPKI_VALUES_REFUSED);
}

#ifndef CH_PROOF_PARTS
#define CH_PROOF_PARTS 39
#endif
#ifndef CH_PROOF_PURPOSES_LEN
#define CH_PROOF_PURPOSES_LEN 64
#endif
#ifndef CH_PROOF_ONE_LEN
#define CH_PROOF_ONE_LEN 64
#endif
#ifndef CH_PROOF_EXT_LEN
#define CH_PROOF_EXT_LEN 64
#endif

int nondet_int(void);

// The shortest Extension TLV: 30 05 06 01 <oid> 04 00.
#define EXTENSION_MIN 7
// The longest extnID content x509_read_extension admits.
#define EXTENSION_ID_MAX 16
// The shortest KeyPurposeId: 06 01 <oid>.
#define PURPOSE_MIN 3

// A reader over buf at any position and either err value.
static void havoc_reader(rbuf *r, const uint8_t *buf, size_t cap) {
    size_t len = nondet_size_t();
    __CPROVER_assume(len <= cap);
    rb_init(r, buf, len);
    r->off = nondet_size_t();
    __CPROVER_assume(r->off <= len);
    r->err = nondet_u8() & 1;
}

// A reader over a heap object of exactly len bytes, for any len up to
// cap, at any position and either err value. Returns the object.
static uint8_t *havoc_heap_reader(rbuf *r, size_t cap) {
    size_t len = nondet_size_t();
    __CPROVER_assume(len <= cap);
    uint8_t *buf = malloc(len);
    __CPROVER_assume(buf != NULL);
    rb_init(r, buf, len);
    r->off = nondet_size_t();
    __CPROVER_assume(r->off <= len);
    r->err = nondet_u8() & 1;
    return buf;
}

// 1 when [inner, inner + inner_len) lies inside [outer, outer + outer_len).
static int inside(const uint8_t *outer, size_t outer_len, const uint8_t *inner, size_t inner_len) {
    return inner != NULL && inner >= outer && inner_len <= outer_len &&
           (size_t)(inner - outer) <= outer_len - inner_len;
}

static void one_purpose(void) {
    rbuf v;
    uint8_t *value = havoc_heap_reader(&v, CH_WEBPKI_EXT_TLV_MAX);
    size_t before = v.off;
    int found = nondet_u8() & 1;
    int prior = found;
    const uint8_t *wanted = (nondet_u8() & 1) ? oid_client_auth : oid_server_auth;
    if (read_purpose(&v, wanted, &found)) {
        __CPROVER_assert(!v.err, "purpose: success leaves err clear");
        __CPROVER_assert(v.off >= before + PURPOSE_MIN, "purpose: moves by three bytes or more");
        __CPROVER_assert(v.off <= v.len, "purpose: never moves past the end");
    }
    __CPROVER_assert(found == prior || found == 1, "purpose: found goes 0 to 1");
    free(value);
}

// x509_read_extension at this walk's cap, from any reader state over
// one byte more than the cap: a success leaves err clear, consumes at
// most CH_WEBPKI_EXT_TLV_MAX bytes, and points the extnID and the
// extnValue inside them.
static void extension_reader(void) {
    rbuf r;
    uint8_t *list = havoc_heap_reader(&r, CH_WEBPKI_EXT_TLV_MAX + 1);
    size_t before = r.off;
    x509_extension ext;
    if (x509_read_extension(&r, CH_WEBPKI_EXT_TLV_MAX, &ext)) {
        __CPROVER_assert(!r.err && r.off <= r.len, "extension: success leaves err clear");
        size_t consumed = r.off - before;
        __CPROVER_assert(consumed >= EXTENSION_MIN && consumed <= CH_WEBPKI_EXT_TLV_MAX,
                         "extension: consumes 7 to CH_WEBPKI_EXT_TLV_MAX bytes");
        __CPROVER_assert(inside(list + before, consumed, ext.oid, ext.oid_len),
                         "extension: the extnID inside the consumed bytes");
        __CPROVER_assert(ext.value_len == 0 ||
                             inside(list + before, consumed, ext.value, ext.value_len),
                         "extension: the extnValue inside the consumed bytes");
        __CPROVER_assert(ext.critical == 0 || ext.critical == 1, "extension: critical is 0 or 1");
    }
    free(list);
}

static void purposes_reader(void) {
    uint8_t purposes[CH_PROOF_PURPOSES_LEN];
    fill_nondet(purposes, sizeof purposes);
    size_t purposes_len = nondet_size_t();
    __CPROVER_assume(purposes_len <= sizeof purposes);
    int found = nondet_int();
    const uint8_t *wanted = (nondet_u8() & 1) ? oid_client_auth : oid_server_auth;
    if (read_ext_key_usage(purposes, purposes_len, wanted, &found)) {
        __CPROVER_assert(found == 0 || found == 1, "eku: found is 0 or 1");
    }
}

static void constraints_reader(void) {
    size_t constraints_len = nondet_size_t();
    __CPROVER_assume(constraints_len <= CH_WEBPKI_EXT_TLV_MAX);
    uint8_t *constraints = malloc(constraints_len);
    __CPROVER_assume(constraints != NULL);
    int ca = nondet_int();
    int path_len = nondet_int();
    if (read_basic_constraints(constraints, constraints_len, &ca, &path_len)) {
        __CPROVER_assert(ca == 0 || ca == 1, "bc: cA is 0 or 1");
        __CPROVER_assert(path_len >= -1 && path_len <= 32767, "bc: path_len in range");
    }
    free(constraints);
}

// The two key identifiers' decoders over any extnValue of up to the cap.
static void key_identifier_readers(void) {
    size_t value_len = nondet_size_t();
    __CPROVER_assume(value_len <= CH_WEBPKI_EXT_TLV_MAX);
    uint8_t *value = malloc(value_len);
    __CPROVER_assume(value != NULL);
    int subject = read_subject_key_identifier(value, value_len);
    int authority = read_authority_key_identifier(value, value_len);
    __CPROVER_assert(subject == 0 || subject == 1, "ski: answers 0 or 1");
    __CPROVER_assert(authority == 0 || authority == 1, "aki: answers 0 or 1");
    free(value);
}

// 1 when id's bytes are the n bytes of oid.
static int id_is(const extension_id *id, const uint8_t *oid, size_t n) {
    return id->oid_len == n && memcmp(id->oid, oid, n) == 0;
}

static void one_extension(void) {
    uint8_t list[CH_PROOF_ONE_LEN];
    fill_nondet(list, sizeof list);
    rbuf r;
    havoc_reader(&r, list, sizeof list);
    size_t before = r.off;
    int arm = nondet_int();
    int is_ca = arm == WEBPKI_ARM_ISSUER || arm == WEBPKI_ARM_CLIENT_ISSUER ||
                arm == WEBPKI_ARM_ISSUER_RFC5280;
    int critical_required = arm == WEBPKI_ARM_ISSUER || arm == WEBPKI_ARM_CLIENT_ISSUER;
    webpki_cert out;
    out.seen = nondet_u8();
    out.is_ca = nondet_u8();
    out.path_len = nondet_int();
    uint8_t other[1];
    out.san = (nondet_u8() & 1) ? other : NULL;
    out.san_len = nondet_size_t();
    out.values = nondet_u8();
    const webpki_cert prior = out;
    uint8_t alert = ALERT_BAD_CERTIFICATE;
    extension_id id;

    int rc = read_one_extension(&r, arm, &out, &id, &alert);
    __CPROVER_assert(rc == CH_OK || rc == CH_EPROTO, "one extension: CH_OK or CH_EPROTO");
    __CPROVER_assert(values_step(prior.values, out.values),
                     "one extension: values moves from HOLD to REFUSED or stays");
    if (rc != CH_OK) {
        __CPROVER_assert(alert == ALERT_BAD_CERTIFICATE || alert == ALERT_UNSUPPORTED_CERTIFICATE,
                         "one extension: a refusal names one of the two alerts");
        return;
    }
    __CPROVER_assert(alert == ALERT_BAD_CERTIFICATE, "one extension: success keeps the alert");
    __CPROVER_assert(!r.err && r.off <= r.len, "one extension: success leaves err clear");
    size_t consumed = r.off - before;
    __CPROVER_assert(consumed >= EXTENSION_MIN && consumed <= CH_WEBPKI_EXT_TLV_MAX,
                     "one extension: consumes 7 to CH_WEBPKI_EXT_TLV_MAX bytes");
    __CPROVER_assert(id.oid_len >= 1 && id.oid_len <= EXTENSION_ID_MAX &&
                         inside(list + before, consumed, id.oid, id.oid_len),
                     "one extension: the extnID lies inside the consumed bytes");
    // The prior seen bits are any value, and id_repeats, not those bits,
    // refuses a repeat. So a call can add the critical bit alone, to a
    // prior state that holds basicConstraints' bit.
    uint8_t added = (uint8_t)(out.seen ^ prior.seen);
    uint8_t added_kind = (uint8_t)(added & ~WEBPKI_EXT_BASIC_CONSTRAINTS_CRITICAL);
    __CPROVER_assert((out.seen & prior.seen) == prior.seen, "one extension: seen bits stay set");
    __CPROVER_assert(added_kind == 0 || added_kind == WEBPKI_EXT_KEY_USAGE ||
                         added_kind == WEBPKI_EXT_EXT_KEY_USAGE ||
                         added_kind == WEBPKI_EXT_BASIC_CONSTRAINTS || added_kind == WEBPKI_EXT_SAN,
                     "one extension: adds at most one of the four bits");
    __CPROVER_assert((added & WEBPKI_EXT_BASIC_CONSTRAINTS_CRITICAL) == 0 ||
                         id_is(&id, oid_basic_constraints, sizeof oid_basic_constraints),
                     "one extension: the critical bit comes with basicConstraints' extnID alone");
    if (id_is(&id, oid_subject_alt_name, sizeof oid_subject_alt_name)) {
        __CPROVER_assert((out.seen & WEBPKI_EXT_SAN) != 0 &&
                             inside(list + before, consumed, out.san, out.san_len),
                         "one extension: san lies inside the consumed bytes");
    } else {
        __CPROVER_assert(out.san == prior.san && out.san_len == prior.san_len,
                         "one extension: san changes only with its extnID");
    }
    if (id_is(&id, oid_basic_constraints, sizeof oid_basic_constraints)) {
        __CPROVER_assert(out.is_ca == is_ca,
                         "one extension: cA is set for the three issuer arms alone");
        __CPROVER_assert(!critical_required ||
                             (out.seen & WEBPKI_EXT_BASIC_CONSTRAINTS_CRITICAL) != 0,
                         "one extension: a web-profile issuer's basicConstraints is critical");
        __CPROVER_assert(out.path_len >= -1 && out.path_len <= 32767,
                         "one extension: path_len is -1 or a two-octet constraint");
        __CPROVER_assert(is_ca || out.path_len == -1, "one extension: no constraint on a leaf");
    } else {
        __CPROVER_assert(out.is_ca == prior.is_ca && out.path_len == prior.path_len,
                         "one extension: is_ca and path_len change only with their extnID");
    }
}

// A heap object of 1 to EXTENSION_ID_MAX bytes, as an extnID: its length
// in *len.
static uint8_t *havoc_id(size_t *len) {
    *len = nondet_size_t();
    __CPROVER_assume(*len >= 1 && *len <= EXTENSION_ID_MAX);
    uint8_t *oid = malloc(*len);
    __CPROVER_assume(oid != NULL);
    return oid;
}

// id_repeats over any table of fewer than CH_WEBPKI_EXT_COUNT_MAX
// extnIDs, the most the walk holds when it asks, each a heap object of
// exactly its length, against the harness's own compare of each entry.
static void repeat_check(void) {
    extension_ids ids;
    ids.count = nondet_size_t();
    __CPROVER_assume(ids.count < CH_WEBPKI_EXT_COUNT_MAX);
    for (size_t i = 0; i < ids.count; i++) {
        ids.id[i].oid = havoc_id(&ids.id[i].oid_len);
    }
    extension_id id;
    uint8_t *id_bytes = havoc_id(&id.oid_len);
    id.oid = id_bytes;
    int found = 0;
    for (size_t i = 0; i < ids.count; i++) {
        found |= id.oid_len == ids.id[i].oid_len && memcmp(id.oid, ids.id[i].oid, id.oid_len) == 0;
    }
    __CPROVER_assert(id_repeats(&ids, &id) == found, "repeat: 1 exactly when an entry is equal");
    for (size_t i = 0; i < ids.count; i++) {
        free((void *)ids.id[i].oid);
    }
    free(id_bytes);
}

static void whole_walk(void) {
    uint8_t field[CH_PROOF_EXT_LEN];
    fill_nondet(field, sizeof field);
    rbuf t;
    size_t field_len = nondet_size_t();
    __CPROVER_assume(field_len <= sizeof field);
    rb_init(&t, field, field_len);
    size_t before = t.off;
    int arm = nondet_int();
    int is_ca = arm == WEBPKI_ARM_ISSUER || arm == WEBPKI_ARM_CLIENT_ISSUER ||
                arm == WEBPKI_ARM_ISSUER_RFC5280;
    int critical_required = arm == WEBPKI_ARM_ISSUER || arm == WEBPKI_ARM_CLIENT_ISSUER;
    webpki_cert out;
    out.values = nondet_u8();
    const uint8_t values_before = out.values;
    uint8_t alert = ALERT_BAD_CERTIFICATE;

    int rc = webpki_read_extensions(&t, arm, &out, &alert);
    __CPROVER_assert(rc == CH_OK || rc == CH_EPROTO, "walk: CH_OK or CH_EPROTO");
    __CPROVER_assert(values_step(values_before, out.values),
                     "walk: values moves from HOLD to REFUSED or stays");
    if (rc != CH_OK) {
        __CPROVER_assert(alert == ALERT_BAD_CERTIFICATE || alert == ALERT_UNSUPPORTED_CERTIFICATE,
                         "walk: a refusal names one of the two alerts");
        return;
    }
    __CPROVER_assert(alert == ALERT_BAD_CERTIFICATE, "walk: success keeps the alert");
    __CPROVER_assert(!t.err && t.off <= t.len, "walk: success leaves err clear");
    size_t consumed = t.off - before;
    uint8_t required = LEAF_REQUIRED;
    if (arm == WEBPKI_ARM_ISSUER_RFC5280) {
        required = WEBPKI_EXT_BASIC_CONSTRAINTS;
    } else if (arm == WEBPKI_ARM_SERVER_LEAF_RFC5280) {
        required = 0;
    } else if (is_ca) {
        required = ISSUER_REQUIRED;
    } else if (arm == WEBPKI_ARM_CLIENT_LEAF) {
        required = CLIENT_LEAF_REQUIRED;
    }
    __CPROVER_assert((out.seen & required) == required, "walk: the arm's extensions were seen");
    __CPROVER_assert(out.is_ca == is_ca, "walk: is_ca is set for the three issuer arms alone");
    __CPROVER_assert(!critical_required || (out.seen & WEBPKI_EXT_BASIC_CONSTRAINTS_CRITICAL) != 0,
                     "walk: a web-profile issuer saw a critical basicConstraints");
    __CPROVER_assert(is_ca || out.path_len == -1, "walk: no constraint on a leaf");
    __CPROVER_assert(out.path_len >= -1 && out.path_len <= 32767, "walk: path_len in range");
    __CPROVER_assert(out.san == NULL || inside(field + before, consumed, out.san, out.san_len),
                     "walk: san is NULL or inside the consumed bytes");
    __CPROVER_assert(out.san != NULL || out.san_len == 0, "walk: an absent san has no length");
    __CPROVER_assert(is_ca || arm == WEBPKI_ARM_CLIENT_LEAF ||
                         arm == WEBPKI_ARM_SERVER_LEAF_RFC5280 || out.san != NULL,
                     "walk: a server's leaf under the web profile records its san");
}

// Each part is called only in the launch lines that run it, and cbmc
// drops a static function nothing calls, so a line's goto model holds
// no other part's code. proof/coverage.py's reach share of one line then
// does not move when another part's code changes.
int main(void) {
#if CH_PROOF_PARTS & 1
    one_purpose();
    extension_reader();
#endif
#if CH_PROOF_PARTS & 2
    constraints_reader();
    key_identifier_readers();
#endif
#if CH_PROOF_PARTS & 4
    purposes_reader();
#endif
#if CH_PROOF_PARTS & 8
    one_extension();
#endif
#if CH_PROOF_PARTS & 16
    whole_walk();
#endif
#if CH_PROOF_PARTS & 32
    repeat_check();
#endif
    return 0;
}
