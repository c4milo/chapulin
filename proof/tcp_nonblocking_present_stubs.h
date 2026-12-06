// Contract stubs of the last flight of a raw or ca client that presents a
// chain (docs/decisions.md 257), for proof/tcp_nonblocking_harness.c: the
// scheme a request selects, the records of the flight, and the
// on_record_out sink they go through. handshake_psk and handshake_pin
// compile the real calls. A header of its own because that harness sits
// near the 500-line cap. It reads the harness's session r, so the harness
// includes it after r.
#ifndef CH_PROOF_TCP_NONBLOCKING_PRESENT_STUBS_H
#define CH_PROOF_TCP_NONBLOCKING_PRESENT_STUBS_H

#ifdef CH_CLIENT_PRESENTS
// The scheme of the request a step took, as hca_select picks it, or 0. The
// stub answers any scheme for a session that took a request and 0 for one
// that took none, and keeps its answer, so the stub below can hold the
// caller to the scheme handshake_flight.h names.
static uint16_t presented_scheme;
uint16_t hsf_presented_scheme(const handshake_state *h) {
    presented_scheme = 0;
    if (h->certificate_requested) {
        presented_scheme = (uint16_t)(((uint16_t)nondet_u8() << 8) | nondet_u8());
    }
    return presented_scheme;
}

// The length the stub below handed send with last 1, which the step stages.
static size_t presented_last_len;

// handshake_flight.h: the real call seals the Certificate, the
// CertificateVerify and the Finished into records at h->t->tx, hands each to
// send, the last with last 1, and fails with send's error, a signer's or a
// seal's, with h->alert written. The stub may hand one record before the
// last, so take_flight_record runs both ways. h->t->peer_limit, which the
// real call reads, is tcp_nonblocking.c's to write, and no step reads it.
int hsf_present_records(handshake_state *h, uint16_t sigalg, hsf_send_sealed send, void *ctx) {
    __CPROVER_assert(h->server_finished_ok, "present: the server Finished verified first");
    __CPROVER_assert(sigalg != 0 && sigalg == presented_scheme,
                     "present: the scheme hsf_presented_scheme gave");
    __CPROVER_assert(send != NULL && ctx == &r, "present: the step's own sink");
    fill_nondet(r.t.wr_secret, sizeof r.t.wr_secret);
    fill_nondet(r.t.rd_secret, sizeof r.t.rd_secret);
    int rc = CH_OK;
    if (nondet_u8() & 1) {
        size_t sealed_len = nondet_size_t();
        __CPROVER_assume(sealed_len > REC_OVERHEAD && sealed_len <= sizeof r.t.tx);
        rc = send(ctx, sealed_len, 0);
    }
    if (rc == CH_OK && (nondet_u8() & 1)) {
        // A signer's or a seal's refusal.
        rc = CH_ECAP;
        h->alert = nondet_u8();
    }
    if (rc == CH_OK) {
        presented_last_len = nondet_size_t();
        __CPROVER_assume(presented_last_len > REC_OVERHEAD && presented_last_len <= sizeof r.t.tx);
        rc = send(ctx, presented_last_len, 1);
    }
    return rc;
}

// cfg.on_record_out, which hca_config_ok requires beside a provisioned
// slot. It takes a sealed record of the presenting flight, or refuses it.
static int record_out_refused;
static int record_out(void *io, const uint8_t *p, size_t n) {
    (void)io;
    __CPROVER_assert(n > 0 && __CPROVER_r_ok(p, n), "record out: a whole record readable");
    record_out_refused = nondet_u8() & 1;
    return record_out_refused;
}
#endif

#endif
