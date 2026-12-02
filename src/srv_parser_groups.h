// The key exchange groups a server build holds, as bits of the
// client's supported_groups and key_share, and the bits of a group set
// (srv_cfg.h, groups). srv_parser.h includes it, and every file that reads
// the bits reads them through that header. A header of its own because
// srv_parser.h passed 500 lines.
#ifndef CH_SRV_PARSER_GROUPS_H
#define CH_SRV_PARSER_GROUPS_H
#ifdef CH_ROLE_SERVER

#include <stdint.h>

#include "cfg.h"

// The key exchange groups this build can select, one bit each, read
// from the client's supported_groups and from its key_share. Every
// server build holds all four: SRV_GROUP_MLKEM1024 stands for
// CH_GROUP_MLKEM1024 (profile_cfg.h), SRV_GROUP_X25519 for
// CH_GROUP_X25519, SRV_GROUP_X25519MLKEM768 for CH_GROUP_X25519MLKEM768
// and SRV_GROUP_SECP256R1 for CH_GROUP_SECP256R1 (cfg.h). The Makefile
// KEX variable chooses a client's group and selects nothing here;
// srv_kex.h states which group the server prefers (docs/decisions.md 54
// and 63). secp256r1 is the key exchange RFC 9846 §9.1 makes a MUST
// (rfc9846.txt:4548-4550), and it runs over p256_ecdh.[ch], whose
// arithmetic is constant time, never over p256.c, which verifies public
// inputs and branches on them.
//
// A PROFILE=cnsa2 server holds one group, ML-KEM-1024, and none of the
// other three (docs/decisions.md 162). Every other server holds
// ML-KEM-1024 beside them (docs/decisions.md 179). A host server object
// outside PROFILE=cnsa2, where cfg.h sets CH_SRV_P521, holds
// SRV_GROUP_SECP521R1 for CH_GROUP_SECP521R1 too (docs/decisions.md 258).
#define SRV_GROUP_MLKEM1024 0x08
#ifndef CH_PROFILE_CNSA2
#define SRV_GROUP_X25519 0x01
#define SRV_GROUP_X25519MLKEM768 0x02
#define SRV_GROUP_SECP256R1 0x04
#endif
#ifdef CH_SRV_P521
#define SRV_GROUP_SECP521R1 0x10
#endif

// The SRV_GROUP_ bit of a NamedGroup code point, or 0 for a group this
// build does not hold. It is a predicate over a public value and
// changes nothing.
static inline uint8_t srv_group_bit(uint16_t group) {
#ifdef CH_PROFILE_CNSA2
    return group == CH_GROUP_MLKEM1024 ? SRV_GROUP_MLKEM1024 : 0;
#else
    if (group == CH_GROUP_MLKEM1024) {
        return SRV_GROUP_MLKEM1024;
    }
    if (group == CH_GROUP_X25519MLKEM768) {
        return SRV_GROUP_X25519MLKEM768;
    }
    if (group == CH_GROUP_SECP256R1) {
        return SRV_GROUP_SECP256R1;
    }
#ifdef CH_SRV_P521
    if (group == CH_GROUP_SECP521R1) {
        return SRV_GROUP_SECP521R1;
    }
#endif
    return group == CH_GROUP_X25519 ? SRV_GROUP_X25519 : 0;
#endif
}

// Every SRV_GROUP_ bit this build holds, and how many groups that is:
// the longest list ch_srv_cfg.groups takes (srv_cfg.h).
#ifdef CH_PROFILE_CNSA2
#define SRV_GROUPS_HELD SRV_GROUP_MLKEM1024
#define SRV_GROUP_COUNT 1
#elif defined(CH_SRV_P521)
#define SRV_GROUPS_HELD                                                                            \
    (SRV_GROUP_MLKEM1024 | SRV_GROUP_X25519 | SRV_GROUP_X25519MLKEM768 | SRV_GROUP_SECP256R1 |     \
     SRV_GROUP_SECP521R1)
#define SRV_GROUP_COUNT 5
#else
#define SRV_GROUPS_HELD                                                                            \
    (SRV_GROUP_MLKEM1024 | SRV_GROUP_X25519 | SRV_GROUP_X25519MLKEM768 | SRV_GROUP_SECP256R1)
#define SRV_GROUP_COUNT 4
#endif

#endif
#endif
