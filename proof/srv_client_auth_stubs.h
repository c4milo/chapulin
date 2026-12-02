// Contract stubs for srv_client_auth.h's calls as a server driver makes
// them, and the count of whose turn it is among the client's messages
// (docs/decisions.md 257, INV-86). proof/srv_flight_stubs.h and
// proof/srv_accept_harness.c include this file in a build with
// CH_SRV_CLIENT_AUTH, each after it has defined CLIENT_AUTH_SENT(h) and
// CLIENT_AUTH_READ(h): the result its harness gives a handler that sends,
// and one that reads a message.
#ifndef CH_SRV_CLIENT_AUTH_STUBS_H
#define CH_SRV_CLIENT_AUTH_STUBS_H

#include "srv_client_auth.h"

// Which of the client's messages a handshake reads next once the server's
// flight is out. srv_client_auth.h puts that order on the driver, and no
// field of the session records it: the blocking driver holds it by call
// position, and the other two in a step number. So it is counted here.
// Each stub asserts that its turn has come and writes the next one. A
// harness of a driver that keeps a step sets client_turn from the saved
// step before a call, and holds the step the call leaves to the turn.
enum {
    TURN_BEFORE_FLIGHT,
    TURN_CERTIFICATE,
    TURN_CERTIFICATE_VERIFY,
    TURN_FINISHED,
};
static int client_turn;
// The psk_selected of the last selection a stub wrote, which
// srv_client_auth_asks reads, and how many times the driver called
// srv_send_certificate_request.
static uint8_t selected_psk;
static int request_calls;

// srv_client_auth.c's two rules of a configuration, havocked: that file's
// own harness proves them, and the real anchor rule reads every anchor.
int srv_client_auth_config_ok(const ch_cfg *cfg) {
    __CPROVER_assert(__CPROVER_r_ok(cfg, sizeof *cfg), "client auth: cfg readable");
    return nondet_u8() & 1;
}

int srv_client_auth_clock_ok(const ch_cfg *cfg, uint64_t now_seconds) {
    __CPROVER_assert(__CPROVER_r_ok(cfg, sizeof *cfg), "client auth clock: cfg readable");
    (void)now_seconds;
    return nondet_u8() & 1;
}

// srv_client_auth.h: the configuration asks, and no ticket was selected.
// The stub is the header's sentence, because the driver's calls and this
// file's turn both follow from its answer.
int srv_client_auth_asks(const handshake_state *h, const selection *sel) {
    __CPROVER_assert(__CPROVER_r_ok(sel, sizeof *sel), "asks: selection readable");
    return h->t->cfg.srv.client_auth != CH_CLIENT_AUTH_NONE && !sel->psk_selected;
}

int srv_send_certificate_request(handshake_state *h, const selection *sel) {
    __CPROVER_assert(__CPROVER_r_ok(sel, sizeof *sel), "request: selection readable");
    __CPROVER_assert(client_turn == TURN_BEFORE_FLIGHT, "request: part of the server's flight");
    __CPROVER_assert(request_calls == 0, "request: one in a handshake");
    request_calls++;
    return CLIENT_AUTH_SENT(h);
}

int srv_read_client_certificate(handshake_state *h, int *presented) {
    __CPROVER_assert(__CPROVER_w_ok(presented, sizeof *presented), "certificate: answer writable");
    __CPROVER_assert(client_turn == TURN_CERTIFICATE,
                     "client certificate: first after the flight of a handshake that asked");
    int rc = CLIENT_AUTH_READ(h);
    if (rc != CH_OK) {
        // srv_client_auth.h: *presented holds nothing the caller may read.
        return rc;
    }
    *presented = nondet_u8() & 1;
    client_turn = *presented ? TURN_CERTIFICATE_VERIFY : TURN_FINISHED;
    return CH_OK;
}

int srv_read_client_certificate_verify(handshake_state *h) {
    __CPROVER_assert(client_turn == TURN_CERTIFICATE_VERIFY,
                     "client certificate verify: after a Certificate that carried a list");
    int rc = CLIENT_AUTH_READ(h);
    if (rc == CH_OK) {
        client_turn = TURN_FINISHED;
    }
    return rc;
}

// The three places where a stub of srv_flight.h's own handlers joins the
// count.

// srv_send_certificate. RFC 9846 section 4.3.2: the CertificateRequest
// follows the EncryptedExtensions, so the driver made its request call
// before the server's Certificate.
static void turn_at_server_certificate(void) {
    __CPROVER_assert(request_calls == 1, "certificate: after the request call");
}

// srv_send_finished, before it answers: whether this handshake asks. The
// Finished ends the flight, and a handshake that asks made its request
// call inside the flight.
static int turn_at_server_finished(const handshake_state *h) {
    int asks = h->t->cfg.srv.client_auth != CH_CLIENT_AUTH_NONE && !selected_psk;
    __CPROVER_assert(client_turn == TURN_BEFORE_FLIGHT, "finished: it ends the server's flight");
    __CPROVER_assert(!asks || request_calls == 1,
                     "finished: a handshake that asks sent its request");
    return asks;
}

// srv_send_finished, once it answered CH_OK: the client's first turn.
static void turn_after_server_finished(int asks) {
    client_turn = asks ? TURN_CERTIFICATE : TURN_FINISHED;
}

// srv_read_client_finished.
static void turn_at_client_finished(void) {
    __CPROVER_assert(client_turn == TURN_FINISHED,
                     "client finished: after the client's Certificate and CertificateVerify");
}

#endif // CH_SRV_CLIENT_AUTH_STUBS_H
