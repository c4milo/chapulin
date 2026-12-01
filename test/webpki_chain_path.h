// The path the TRUST=webpki chain walk reports (webpki.h): how many
// entries it read, leaf first, and which anchor verified the last of
// them. The SPKI pins may name any key on that path (webpki_pin.h), so a
// path one entry too long lets a pin on an unread certificate through,
// and a wrong anchor index lets a pin on another anchor through.
//
// Included by test/webpki_chain_test.c after its helpers: row_named,
// row_list and walk are that file's.
#ifndef CH_TEST_WEBPKI_CHAIN_PATH_H
#define CH_TEST_WEBPKI_CHAIN_PATH_H

#include "peer_chain.h"

// One accepted row and the path the walk must report for it.
typedef struct {
    const char *name;
    uint8_t path_entries;
    uint8_t anchor_index;
} expected_path;

// The corpus comments and the capture chains name each path: aws sends
// three entries and the walk stops at entry 1; letsencrypt sends four
// and stops at entry 2; rekeyed_intermediate needs all three. The
// captures carry the five published roots in the order AmazonRootCA1,
// SFSRootCAG2, GTSRootR1, GTSRootR4, ISRGRootX2, and each chain ends at
// a different one: acme-v02 reads its leaf, YE2 and Root YE, and ISRG
// Root X2 verifies Root YE, so its fourth entry, X2 under X1, stays
// unread.
static const expected_path expected_paths[] = {
    {"aws",                          2, 0},
    {"gcs",                          2, 0},
    {"r2",                           2, 0},
    {"letsencrypt",                  3, 0},
    {"p384_leaf",                    2, 0},
    {"rekeyed_intermediate",         3, 0},
    {"s3.amazonaws.com",             2, 0},
    {"storage.googleapis.com",       2, 2},
    {"r2.cloudflarestorage.com",     2, 3},
    {"acme-v02.api.letsencrypt.org", 3, 4},
};

// A corpus or capture row by name.
static const webpki_corpus_chain *row_by_name(const char *name) {
    for (size_t i = 0; i < sizeof webpki_corpus_chains / sizeof webpki_corpus_chains[0]; i++) {
        if (strcmp(webpki_corpus_chains[i].name, name) == 0) {
            return &webpki_corpus_chains[i];
        }
    }
    for (size_t i = 0; i < sizeof webpki_capture_chains / sizeof webpki_capture_chains[0]; i++) {
        if (strcmp(webpki_capture_chains[i].name, name) == 0) {
            return &webpki_capture_chains[i];
        }
    }
    (void)fprintf(stderr, "FAIL no row named %s\n", name);
    failures++;
    return NULL;
}

// The walk over a row's own list, under the row's configuration with its
// anchors replaced. Returns the return code and leaves the path in leaf.
static int walk_under(const webpki_corpus_chain *row, const webpki_corpus_anchor *anchors,
                      size_t anchor_count, webpki_leaf_info *leaf) {
    webpki_corpus_chain changed = *row;
    changed.anchors = anchors;
    changed.anchor_count = anchor_count;
    const uint8_t *list = NULL;
    size_t list_len = 0;
    uint8_t alert = 0;
    CHECK(row_list(row, &list, &list_len));
    return walk(&changed, list, list_len, leaf, &alert);
}

static void test_path_outputs(void) {
    for (size_t i = 0; i < sizeof expected_paths / sizeof expected_paths[0]; i++) {
        const expected_path *want = &expected_paths[i];
        const webpki_corpus_chain *row = row_by_name(want->name);
        if (row == NULL) {
            continue;
        }
        webpki_leaf_info leaf;
        int rc = walk_under(row, row->anchors, row->anchor_count, &leaf);
        if (rc != CH_OK || leaf.path_entries != want->path_entries ||
            leaf.anchor_index != want->anchor_index) {
            (void)fprintf(stderr, "FAIL %s: rc %d path %u anchor %zu, want path %u anchor %u\n",
                          want->name, rc, leaf.path_entries, leaf.anchor_index, want->path_entries,
                          want->anchor_index);
            failures++;
        }
    }
}

// The anchor index follows the anchor that verified, not the first one
// configured and not the first one naming the issuer. The aws chain
// under the P-384 root then its own ends at index 1. The r2 chain under
// two anchors with the P-384 root's Name, the impostor key first and the
// real key second, which is a root re-keyed under one Name, ends at the
// second: the first names the issuer and verifies nothing. The same two
// anchors the other way round end at index 0.
static void test_anchor_index(void) {
    const webpki_corpus_chain *aws = row_named(ROW_AWS, "aws");
    const webpki_corpus_chain *r2 = row_named(ROW_R2, "r2");
    const webpki_corpus_chain *impostor = row_named(ROW_ANCHOR_KEY_MISMATCH, "anchor_key_mismatch");
    webpki_leaf_info leaf;
    webpki_corpus_anchor anchors[2] = {r2->anchors[0], aws->anchors[0]};
    CHECK(walk_under(aws, anchors, 2, &leaf) == CH_OK);
    CHECK(leaf.path_entries == 2 && leaf.anchor_index == 1);
    anchors[0] = impostor->anchors[0];
    anchors[1] = r2->anchors[0];
    CHECK(walk_under(r2, anchors, 2, &leaf) == CH_OK);
    CHECK(leaf.path_entries == 2 && leaf.anchor_index == 1);
    anchors[0] = r2->anchors[0];
    anchors[1] = impostor->anchors[0];
    CHECK(walk_under(r2, anchors, 2, &leaf) == CH_OK);
    CHECK(leaf.path_entries == 2 && leaf.anchor_index == 0);
}

// An anchor whose subject Name equals the issuer Name and whose key
// does not verify the signature authorizes nothing: the corpus row
// anchor_key_mismatch carries the P-384 root's Name over another key,
// and the same chain under the real root is accepted.
static void test_anchor_name_alone(void) {
    const webpki_corpus_chain *r2 = row_named(ROW_R2, "r2");
    const webpki_corpus_chain *impostor = row_named(ROW_ANCHOR_KEY_MISMATCH, "anchor_key_mismatch");
    CHECK(impostor->anchor_count == 1 && r2->anchor_count == 1);
    CHECK(impostor->anchors[0].name_len == r2->anchors[0].name_len &&
          memcmp(impostor->anchors[0].name, r2->anchors[0].name, r2->anchors[0].name_len) == 0);
    CHECK(impostor->anchors[0].spki_len != r2->anchors[0].spki_len ||
          memcmp(impostor->anchors[0].spki, r2->anchors[0].spki, r2->anchors[0].spki_len) != 0);
    CHECK(impostor->message == r2->message);
}

// The bytes peer_chain_keep writes for a path: the count, then each
// certificate behind its u24 length (peer_chain.h).
static size_t kept_len(const entries *e, uint8_t path_entries) {
    size_t n = 1;
    for (uint8_t i = 0; i < path_entries && i < e->count; i++) {
        n += 3 + e->cert_len[i];
    }
    return n;
}

// One accepted row: the room holds the certificates of the path the walk
// read, each byte for byte, and no certificate after them, where the
// list holds one. A room of the path's exact length takes it, and one
// byte less takes nothing.
static void check_kept_path(const webpki_corpus_chain *row) {
    static uint8_t room[CH_MIN_RXBUF];
    const uint8_t *list = NULL;
    size_t list_len = 0;
    webpki_leaf_info leaf;
    entries e;
    memset(&e, 0, sizeof e);
    CHECK(row_list(row, &list, &list_len) && split_list(list, list_len, &e));
    CHECK(walk_under(row, row->anchors, row->anchor_count, &leaf) == CH_OK);
    CHECK(leaf.path_entries <= e.count);
    memset(room, 0xaa, sizeof room);
    CHECK(peer_chain_keep(list, list_len, leaf.path_entries, room, sizeof room) == CH_OK);
    const uint8_t *der = NULL;
    size_t der_len = 0;
    for (uint8_t i = 0; i < leaf.path_entries && i < e.count; i++) {
        CHECK(peer_chain_certificate(room, sizeof room, i, &der, &der_len) == CH_OK);
        CHECK(der_len == e.cert_len[i] && memcmp(der, e.cert[i], der_len) == 0);
        CHECK(der > room && der + der_len <= room + sizeof room);
    }
    der = NULL;
    CHECK(peer_chain_certificate(room, sizeof room, leaf.path_entries, &der, &der_len) ==
          CH_EINVAL);
    CHECK(der == NULL);
    size_t need = kept_len(&e, leaf.path_entries);
    CHECK(room[need] == 0xaa); // nothing is written past the path
    CHECK(peer_chain_keep(list, list_len, leaf.path_entries, room, need) == CH_OK);
    CHECK(peer_chain_certificate(room, need, leaf.path_entries - 1, &der, &der_len) == CH_OK);
    room[0] = 0xaa;
    CHECK(peer_chain_keep(list, list_len, leaf.path_entries, room, need - 1) == CH_ECAP);
    CHECK(room[0] == 0);
    CHECK(peer_chain_certificate(room, need - 1, 0, &der, &der_len) == CH_EINVAL);
}

static void test_kept_path(void) {
    for (size_t i = 0; i < sizeof expected_paths / sizeof expected_paths[0]; i++) {
        const webpki_corpus_chain *row = row_by_name(expected_paths[i].name);
        if (row != NULL) {
            check_kept_path(row);
        }
    }
    // A list that holds fewer entries than the path names, and a room of
    // no byte.
    const webpki_corpus_chain *r2 = row_named(ROW_R2, "r2");
    const uint8_t *list = NULL;
    size_t list_len = 0;
    entries e;
    static uint8_t room[CH_MIN_RXBUF];
    memset(&e, 0, sizeof e);
    CHECK(row_list(r2, &list, &list_len) && split_list(list, list_len, &e));
    CHECK(e.count >= 2);
    room[0] = 0xaa;
    CHECK(peer_chain_keep(list, list_len, (uint8_t)(e.count + 1), room, sizeof room) == CH_EPROTO);
    CHECK(room[0] == 0);
    CHECK(peer_chain_keep(list, list_len, 1, room, 0) == CH_ECAP);
    // A path of no certificate, and a list cut inside its first entry.
    room[0] = 0xaa;
    CHECK(peer_chain_keep(list, list_len, 0, room, sizeof room) == CH_EPROTO && room[0] == 0);
    room[0] = 0xaa;
    CHECK(peer_chain_keep(list, 3 + e.cert_len[0] + 1, 1, room, sizeof room) == CH_EPROTO);
    CHECK(room[0] == 0);
    // A room that no peer_chain_keep wrote: a count past its certificates,
    // a certificate of no byte, one that runs past the room, and no room.
    const uint8_t *der = NULL;
    size_t der_len = 0;
    CHECK(peer_chain_keep(list, list_len, 1, room, sizeof room) == CH_OK);
    room[0] = 2; // the room holds one certificate
    CHECK(peer_chain_certificate(room, kept_len(&e, 1), 0, &der, &der_len) == CH_OK);
    CHECK(der == room + 4 && der_len == e.cert_len[0]);
    CHECK(peer_chain_certificate(room, kept_len(&e, 1), 1, &der, &der_len) == CH_EINVAL);
    CHECK(peer_chain_certificate(room, kept_len(&e, 1) - 1, 0, &der, &der_len) == CH_EINVAL);
    CHECK(peer_chain_certificate(room, 0, 0, &der, &der_len) == CH_EINVAL);
    room[1] = 0;
    room[2] = 0;
    room[3] = 0;
    CHECK(peer_chain_certificate(room, sizeof room, 0, &der, &der_len) == CH_EINVAL);
    // A count under the certificates the room holds: the count bounds the
    // index, whatever bytes follow.
    CHECK(peer_chain_keep(list, list_len, 2, room, sizeof room) == CH_OK);
    CHECK(peer_chain_certificate(room, sizeof room, 1, &der, &der_len) == CH_OK);
    room[0] = 1;
    CHECK(peer_chain_certificate(room, sizeof room, 1, &der, &der_len) == CH_EINVAL);
}

#endif
