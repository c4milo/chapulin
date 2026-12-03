// Contract stubs of handshake_client_auth.c's two rules of a client's own
// certificate, for proof/srv_accept_harness.c in a TRUST=webpki build.
// ch_srv_accept applies them to refuse a server configuration that sets
// one. proof/hca_harness.c proves them, and their real bodies read the
// slots' chains and keys, which no line under that harness reads. A
// header of its own because that harness sits near the 500-line cap.
#ifndef CH_SRV_ACCEPT_HCA_STUBS_H
#define CH_SRV_ACCEPT_HCA_STUBS_H

#include "handshake_client_auth.h"

int hca_slots_empty(const ch_cfg *cfg) {
    __CPROVER_assert(__CPROVER_r_ok(cfg, sizeof *cfg), "hca_slots_empty: cfg readable");
    return nondet_u8() & 1;
}

int hca_config_ok(const ch_cfg *cfg) {
    __CPROVER_assert(__CPROVER_r_ok(cfg, sizeof *cfg), "hca_config_ok: cfg readable");
    return nondet_u8() & 1;
}

#endif
