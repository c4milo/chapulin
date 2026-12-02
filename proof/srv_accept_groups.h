// The group list of a server's configuration, for proof/srv_accept_harness.c
// (docs/decisions.md 257): any list or none, which srv.c's groups_ok
// judges, and the rules a list must meet for a flight to run under it. A
// header of its own because that harness sits near the 500-line cap.
#ifndef CH_SRV_ACCEPT_GROUPS_H
#define CH_SRV_ACCEPT_GROUPS_H

#include "srv_parser.h"

// One entry more than the build holds, so a list too long is reached.
static uint16_t group_list[SRV_GROUP_COUNT + 1];

// Any list, each entry any code point, and any count.
static void fill_groups(ch_srv_cfg *srv) {
    srv->groups = (nondet_u8() & 1) ? group_list : NULL;
    srv->group_count = nondet_size_t();
    for (size_t i = 0; i < SRV_GROUP_COUNT + 1; i++) {
        group_list[i] = nondet_u16();
    }
}

// Whether the list meets srv_cfg.h's rules: none, or 1 to
// SRV_GROUP_COUNT code points of groups the build holds. It reads no
// entry past SRV_GROUP_COUNT, and decides the count first.
static int groups_meet_rules(const ch_srv_cfg *srv) {
    if (srv->groups == NULL) {
        return srv->group_count == 0;
    }
    int held = srv->group_count >= 1 && srv->group_count <= SRV_GROUP_COUNT;
    for (size_t i = 0; i < SRV_GROUP_COUNT; i++) {
        held = held && (i >= srv->group_count || srv_group_bit(srv->groups[i]) != 0);
    }
    return held;
}

#endif
