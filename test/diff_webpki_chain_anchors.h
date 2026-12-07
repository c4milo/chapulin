// The chain differential's anchor mutations (test/diff_webpki_chain.h):
// each anchor dropped, every key swapped, a row's anchors after decoys,
// more than the twelve a cap allowed before docs/decisions.md 131, each
// anchor given each certificate the corpus anchors carry, and the flags of
// docs/decisions.md 296 set and cleared. They sit
// in a header of their own so that file stays under the 500 lines
// lint-size holds. Included by that file alone, after diff_chain_compare.
#ifndef CH_DIFF_WEBPKI_CHAIN_ANCHORS_H
#define CH_DIFF_WEBPKI_CHAIN_ANCHORS_H

// Each anchor dropped in turn, and the array emptied.
static void diff_chain_anchor_sets(const diff_chain_case *base) {
    static webpki_corpus_anchor kept[DIFF_CHAIN_ANCHORS];
    diff_chain_case c = *base;
    c.anchor_count = 0;
    diff_chain_compare(&c);
    for (size_t drop = 0; drop < base->anchor_count; drop++) {
        size_t n = 0;
        for (size_t i = 0; i < base->anchor_count; i++) {
            if (i != drop) {
                kept[n++] = base->anchors[i];
            }
        }
        c.anchors = kept;
        c.anchor_count = n;
        diff_chain_compare(&c);
    }
}

// Every anchor's key swapped for a key no corpus certificate is signed
// under, so each anchor's Name still names an issuer and no anchor
// verifies one.
static void diff_chain_anchor_keys(const diff_chain_case *base, const webpki_corpus_anchor *other) {
    static webpki_corpus_anchor swapped[DIFF_CHAIN_ANCHORS];
    if (base->anchor_count == 0) {
        return;
    }
    for (size_t i = 0; i < base->anchor_count; i++) {
        swapped[i] = base->anchors[i];
        swapped[i].spki = other->spki;
        swapped[i].spki_len = other->spki_len;
    }
    diff_chain_case c = *base;
    c.anchors = swapped;
    diff_chain_compare(&c);
}

// The row's anchors after decoys, DIFF_CHAIN_ANCHORS in all, so the
// anchor that verifies sits at an index past twelve. Each decoy carries
// other's key under a Name no certificate names, so the walk compares its
// Name and verifies nothing under it.
static void diff_chain_many_anchors(const diff_chain_case *base,
                                    const webpki_corpus_anchor *other) {
    static const uint8_t decoy_name[] = {0x30, 0x10, 0x31, 0x0e, 0x30, 0x0c, 0x06, 0x03, 0x55,
                                         0x04, 0x03, 0x0c, 0x05, 'd',  'e',  'c',  'o',  'y'};
    static webpki_corpus_anchor many[DIFF_CHAIN_ANCHORS];
    if (base->anchor_count == 0 || base->anchor_count > DIFF_CHAIN_ANCHORS) {
        return;
    }
    size_t decoys = DIFF_CHAIN_ANCHORS - base->anchor_count;
    for (size_t i = 0; i < decoys; i++) {
        many[i] = *other;
        many[i].name = decoy_name;
        many[i].name_len = sizeof decoy_name;
    }
    for (size_t i = 0; i < base->anchor_count; i++) {
        many[decoys + i] = base->anchors[i];
    }
    diff_chain_case c = *base;
    c.anchors = many;
    c.anchor_count = DIFF_CHAIN_ANCHORS;
    diff_chain_compare(&c);
}

// The most distinct certificates the corpus anchors carry: eleven today,
// and one more.
#define DIFF_CHAIN_CERTIFICATES 12

// 1 when with[0..count) holds a, or a carries no certificate.
static int diff_chain_certificate_seen(const webpki_corpus_anchor *const *with, size_t count,
                                       const webpki_corpus_anchor *a) {
    int seen = a->certificate == NULL;
    for (size_t k = 0; k < count && !seen; k++) {
        seen = with[k]->certificate == a->certificate;
    }
    return seen;
}

// Writes to with each corpus anchor that carries a certificate no anchor
// before it carries, and returns their count.
static size_t diff_chain_certificates(const webpki_corpus_anchor **with) {
    size_t count = 0;
    for (size_t r = 0; r < sizeof webpki_corpus_chains / sizeof webpki_corpus_chains[0]; r++) {
        const webpki_corpus_chain *row = &webpki_corpus_chains[r];
        for (size_t i = 0; i < row->anchor_count; i++) {
            if (diff_chain_certificate_seen(with, count, &row->anchors[i])) {
                continue;
            }
            if (count == DIFF_CHAIN_CERTIFICATES) {
                die("webpki_chain: corpus anchors carry over DIFF_CHAIN_CERTIFICATES");
            }
            with[count++] = &row->anchors[i];
        }
    }
    return count;
}

// Every anchor of the row given one certificate in turn: each one a
// corpus anchor carries, then none (docs/decisions.md 263). A certificate
// of another root names another subject or key, so the walk refuses it
// with unknown_ca, and one of the row's own root runs each check of the
// anchor's certificate.
static void diff_chain_anchor_certificates(const diff_chain_case *base) {
    static webpki_corpus_anchor carried[DIFF_CHAIN_ANCHORS];
    const webpki_corpus_anchor *with[DIFF_CHAIN_CERTIFICATES] = {NULL};
    size_t count = diff_chain_certificates(with);
    if (base->anchor_count == 0 || base->anchor_count > DIFF_CHAIN_ANCHORS) {
        return;
    }
    for (size_t k = 0; k <= count; k++) {
        for (size_t i = 0; i < base->anchor_count; i++) {
            carried[i] = base->anchors[i];
            carried[i].certificate = k < count ? with[k]->certificate : NULL;
            carried[i].certificate_len = k < count ? with[k]->certificate_len : 0;
        }
        diff_chain_case c = *base;
        c.anchors = carried;
        diff_chain_compare(&c);
    }
}

// Every anchor given CH_ANCHOR_RFC5280, every flag cleared, and each
// anchor's flag changed alone (docs/decisions.md 296). One flag moves the
// whole walk to the RFC5280 arms, and an anchor without it still refuses
// a path that fails the web profile, so each set reads the row's chain
// another way.
static void diff_chain_anchor_flags(const diff_chain_case *base) {
    static webpki_corpus_anchor flagged[DIFF_CHAIN_ANCHORS];
    if (base->anchor_count == 0 || base->anchor_count > DIFF_CHAIN_ANCHORS) {
        return;
    }
    diff_chain_case c = *base;
    c.anchors = flagged;
    for (size_t k = 0; k < base->anchor_count + 2; k++) {
        for (size_t i = 0; i < base->anchor_count; i++) {
            flagged[i] = base->anchors[i];
            if (k == base->anchor_count) {
                flagged[i].flags |= CH_ANCHOR_RFC5280;
            } else if (k == base->anchor_count + 1) {
                flagged[i].flags &= ~(uint32_t)CH_ANCHOR_RFC5280;
            } else if (k == i) {
                flagged[i].flags ^= CH_ANCHOR_RFC5280;
            }
        }
        diff_chain_compare(&c);
    }
}

#endif
