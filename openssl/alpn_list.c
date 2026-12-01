// Contract in alpn_list.h. The bytes are the program's own list, never a
// peer's: chapulin reads the peer's list.
#include "alpn_list.h"

#include <string.h>

// Walks the wire form and writes each name it holds to names, when names
// is not NULL. Returns the count, or CH_ALPN_MAX + 1 for a form that
// chapulin's rules refuse.
static size_t walk(const uint8_t *wire, size_t wire_len, ch_alpn_protocol *names) {
    size_t count = 0;
    size_t off = 0;
    while (off < wire_len) {
        size_t name_len = wire[off];
        if (name_len == 0 || name_len > CH_ALPN_NAME_MAX || name_len > wire_len - off - 1 ||
            count == CH_ALPN_MAX) {
            return CH_ALPN_MAX + 1;
        }
        if (names != NULL) {
            names[count].name = wire + off + 1;
            names[count].name_len = name_len;
        }
        count++;
        off += 1 + name_len;
    }
    return count;
}

static int name_repeats(const ch_alpn_protocol *names, size_t i) {
    for (size_t j = 0; j < i; j++) {
        if (names[i].name_len == names[j].name_len &&
            memcmp(names[i].name, names[j].name, names[i].name_len) == 0) {
            return 1;
        }
    }
    return 0;
}

int alpn_list_set(alpn_list *list, const unsigned char *protos, size_t protos_len) {
    ch_alpn_protocol names[CH_ALPN_MAX];
    if (protos_len > ALPN_WIRE_LEN_MAX || (protos == NULL && protos_len != 0)) {
        return 0;
    }
    size_t count = walk(protos, protos_len, names);
    if (count > CH_ALPN_MAX) {
        return 0;
    }
    for (size_t i = 0; i < count; i++) {
        if (name_repeats(names, i)) {
            return 0;
        }
    }
    if (protos_len != 0) {
        memcpy(list->wire, protos, protos_len);
    }
    list->wire_len = protos_len;
    return 1;
}

size_t alpn_list_names(const alpn_list *list, ch_alpn_protocol *names) {
    size_t count = walk(list->wire, list->wire_len, names);
    return count > CH_ALPN_MAX ? 0 : count;
}
