// Proves: ch_certificate_request_write (certificate_request.c) is memory
// safe and free of UB over any CPU value, key, noise and room, and any
// names up to the harness's bounds, a NULL name and a NULL array among
// them. And that it keeps what certificate_request.h states:
// - it takes a name exactly when the header's rule does, which
//   name_allowed below states a second way;
// - it answers CH_EINVAL for each input the header names, and signs
//   nothing then, and CH_ECAP only when the room is below
//   CH_CERTIFICATE_REQUEST_ROOM;
// - it signs once, under the caller's CPU value, key and noise, and a
//   noise of zeros never reaches the signer, which asserts on one;
// - *der_len is 0 on each refusal and at most der_cap on CH_OK, and the
//   writer never passes der_cap;
// - CH_CERTIFICATE_REQUEST_ROOM holds the request of any names, at every
//   length and count the call takes.
//
// The key pair and the signer are stubs in this file that answer either
// verdict, and SHA-256 is harness.h's. The writer's calls are stubs too,
// with buf.h's contract and the copy left out: they move the length, and
// check that the source is readable and the room writable. With the bytes
// copied, cbmc gave no formula in 4 minutes. The buf harness proves them. The p256_ecdh and
// p256_sign harnesses prove the real calls. bin/certificate_request_test holds the bytes to
// OpenSSL's.
#define CH_PROOF_STUB_SHA256
#include "harness.h"

#include "certificate_request.c"

#define NAME_MAX_HERE 5
#define COUNT_HERE 2

static uint32_t caller_cpu;
static int key_ok;
static int signatures;
static int signer_verdict;

void wb_init(wbuf *w, uint8_t *p, size_t cap) {
    __CPROVER_assert(__CPROVER_w_ok(p, cap), "wb_init: the room is writable");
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

void sha256_update_hw(sha256 *s, const uint8_t *in, size_t n) {
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(in, n), "sha256_update_hw: input readable");
    fill_nondet((uint8_t *)s, sizeof *s);
}

void sha256_final_hw(sha256 *s, uint8_t out[SHA256_LEN]) {
    fill_nondet((uint8_t *)s, sizeof *s);
    fill_nondet(out, SHA256_LEN);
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
    __CPROVER_assert(cap == P256_SIG_MAX && __CPROVER_w_ok(sig, cap), "the room is a signature's");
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

// The header's rule for a name of up to NAME_MAX_HERE bytes, by the
// neighbours of each byte. No label here can pass 63 bytes.
static int name_allowed(const ch_dns_name *name) {
    if (name->name == NULL || name->len == 0) {
        return 0;
    }
    size_t from = name->len >= 2 && name->name[0] == '*' && name->name[1] == '.' ? 2 : 0;
    int dots = 0;
    int last_has_more_than_digits = 0;
    for (size_t i = from; i < name->len; i++) {
        uint8_t c = name->name[i];
        uint8_t before = i == from ? '.' : name->name[i - 1];
        uint8_t after = i + 1 == name->len ? '.' : name->name[i + 1];
        int letter = (uint8_t)((c | 0x20) - 'a') < 26;
        int digit = (uint8_t)(c - '0') < 10;
        if (c == '.') {
            dots++;
            last_has_more_than_digits = 0;
            if (before == '.' || after == '.') {
                return 0;
            }
        } else if (c == '-') {
            last_has_more_than_digits = 1;
            if (before == '.' || after == '.') {
                return 0;
            }
        } else if (letter) {
            last_has_more_than_digits = 1;
        } else if (!digit) {
            return 0;
        }
    }
    return dots >= 1 && last_has_more_than_digits;
}

// The room of any names the call takes: a name's element is at most three
// bytes longer than the name, and any sum of such elements fits.
static void room_holds_every_request(void) {
    size_t len = nondet_size_t();
    __CPROVER_assume(len <= CH_DNS_NAME_LEN_MAX);
    __CPROVER_assert(element_len(len) <= len + 3, "a name's header is three bytes at most");
    size_t count = nondet_size_t();
    size_t total = nondet_size_t();
    size_t elements = nondet_size_t();
    __CPROVER_assume(count >= 1 && count <= CH_CERTIFICATE_REQUEST_NAMES_MAX);
    __CPROVER_assume(total <= count * CH_DNS_NAME_LEN_MAX && elements <= total + 3 * count);
    request_lengths n = measure(elements);
    size_t body = body_len(&n, P256_SIG_MAX);
    __CPROVER_assert(body < 65536, "a length field of two bytes holds each length");
    __CPROVER_assert(element_len(body) <= CH_CERTIFICATE_REQUEST_ROOM(total, count),
                     "the room holds the longest request");
}

int main(void) {
    room_holds_every_request();

    uint8_t priv[P256_PRIV_LEN];
    uint8_t noise[P256_NOISE_LEN];
    uint8_t text[COUNT_HERE][NAME_MAX_HERE];
    ch_dns_name names[COUNT_HERE];
    uint8_t der[CH_CERTIFICATE_REQUEST_ROOM(COUNT_HERE * NAME_MAX_HERE, COUNT_HERE)];
    fill_nondet(priv, sizeof priv);
    fill_nondet(noise, sizeof noise);
    size_t total = 0;
    size_t count = nondet_size_t();
    __CPROVER_assume(count <= COUNT_HERE || count > CH_CERTIFICATE_REQUEST_NAMES_MAX);
    int names_allowed = count >= 1 && count <= COUNT_HERE;
    for (size_t i = 0; i < COUNT_HERE; i++) {
        fill_nondet(text[i], NAME_MAX_HERE);
        names[i].name = nondet_u8() & 1 ? text[i] : NULL;
        names[i].len = nondet_size_t();
        __CPROVER_assume(names[i].len <= NAME_MAX_HERE);
        if (i < count) {
            total += names[i].len;
            names_allowed = names_allowed && name_allowed(&names[i]);
        }
    }
    const ch_dns_name *names_or_null = nondet_u8() & 1 ? names : NULL;
    uint8_t any = 0;
    for (int i = 0; i < P256_NOISE_LEN; i++) {
        any |= noise[i];
    }
    size_t cap = nondet_size_t();
    __CPROVER_assume(cap <= sizeof der);
    size_t der_len = nondet_size_t();
    caller_cpu = nondet_u32();

    int rc = ch_certificate_request_write(caller_cpu, priv, noise, names_or_null, count, der, cap,
                                          &der_len);

    int inputs_ok = cpu_value_ok(caller_cpu) && names_or_null != NULL && names_allowed && any != 0;
    __CPROVER_assert(rc == CH_OK || rc == CH_ECAP || rc == CH_EINVAL, "one of its three codes");
    __CPROVER_assert(signatures == (rc == CH_OK || (inputs_ok && key_ok && rc == CH_EINVAL)),
                     "one signature, for inputs the header takes alone");
    __CPROVER_assert((rc == CH_EINVAL) ==
                         (!inputs_ok || !key_ok || (signatures == 1 && !signer_verdict)),
                     "CH_EINVAL for what the header names, a signer that gave none among it");
    __CPROVER_assert(rc != CH_ECAP || cap < CH_CERTIFICATE_REQUEST_ROOM(total, count),
                     "the header's room always fits");
    __CPROVER_assert(rc == CH_OK ? der_len != 0 && der_len <= cap : der_len == 0,
                     "the length is the request's, or 0");
    return 0;
}
