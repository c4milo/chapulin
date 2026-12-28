// The stubs of the certificate_sign and ca_certificate_sign harnesses: the
// two readers of certificate_sign_read.c, the key pair, the signer and the
// three calls of webpki_time.c, which answer any verdict within their
// contracts, and buf.h's writer with the copy left out. A harness includes
// this file after the sources it proves, and defines SUBJECT_MAX_HERE, the
// longest issuer's Name, and AUTHORITY_READS_MAX.
#ifndef CH_PROOF_CERTIFICATE_SIGN_STUBS_H
#define CH_PROOF_CERTIFICATE_SIGN_STUBS_H

#define KEY_IDENTIFIER_MAX_HERE 4
#define AUTHORITY_HERE (SUBJECT_MAX_HERE + KEY_IDENTIFIER_MAX_HERE)

uint64_t nondet_u64(void);

static uint32_t caller_cpu;
// The purpose of each read of the authority that the harness expects.
static uint8_t purposes[AUTHORITY_READS_MAX];
static int key_ok;
static int authority_ok;
static int request_ok;
static uint64_t issuer_end;
static int issuer_path_len;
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
    __CPROVER_assert(authority_reads < AUTHORITY_READS_MAX && purpose == purposes[authority_reads],
                     "the authority is read for each purpose the call serves");
    __CPROVER_assert(authority_reads == 0 || authority_ok, "a refused authority is read no more");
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
        issuer_path_len = nondet_int();
        __CPROVER_assume(issuer_path_len >= -1);
        issuer->path_len = issuer_path_len;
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

#endif
