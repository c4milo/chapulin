// Contract in group_list.h and openssl/ssl_ctx.h.
#include "group_list.h"

#include <string.h>

#include "chapulin_object.h"

// OpenSSL's names of the five groups chapulin's host server holds
// (docs/decisions.md 261).
static const struct {
    const char *name;
    uint16_t code_point;
} group_names[] = {
    {"X25519MLKEM768", CH_GROUP_X25519MLKEM768},
    {"MLKEM1024",      CH_GROUP_MLKEM1024     },
    {"X25519",         CH_GROUP_X25519        },
    {"secp256r1",      CH_GROUP_SECP256R1     },
    {"P-256",          CH_GROUP_SECP256R1     },
    {"prime256v1",     CH_GROUP_SECP256R1     },
    {"secp521r1",      CH_GROUP_SECP521R1     },
    {"P-521",          CH_GROUP_SECP521R1     },
};

static char ascii_lower(char c) {
    return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

// Whether the len bytes at text are name, each letter compared without
// its case, as OpenSSL compares a group's name. No locale changes it.
static int name_is(const char *text, size_t len, const char *name) {
    if (strlen(name) != len) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        if (ascii_lower(text[i]) != ascii_lower(name[i])) {
            return 0;
        }
    }
    return 1;
}

// The code point of the name of len bytes, or 0 for a name the layer does
// not know.
static uint16_t group_named(const char *text, size_t len) {
    for (size_t i = 0; i < sizeof group_names / sizeof group_names[0]; i++) {
        if (name_is(text, len, group_names[i].name)) {
            return group_names[i].code_point;
        }
    }
    return 0;
}

static int list_holds(const group_list *list, uint16_t code_point) {
    for (size_t i = 0; i < list->count; i++) {
        if (list->groups[i] == code_point) {
            return 1;
        }
    }
    return 0;
}

// Adds the entry of len bytes at entry to list: a name, or '?' and a name
// that the list may drop. Returns 1, or 0 for an entry the layer refuses.
static int take_entry(group_list *list, const char *entry, size_t len) {
    int may_drop = len > 0 && entry[0] == '?';
    if (may_drop) {
        entry++;
        len--;
    }
    if (len == 0 || entry[0] == '*' || entry[0] == '-' || memchr(entry, '/', len) != NULL) {
        return 0;
    }
    uint16_t code_point = group_named(entry, len);
    if (code_point == 0) {
        return may_drop;
    }
    // The names give five code points at most, so the list never fills.
    if (!list_holds(list, code_point)) {
        list->groups[list->count++] = code_point;
    }
    return 1;
}

int group_list_parse(group_list *list, const char *str) {
    group_list parsed = {{0}, 0};
    if (str == NULL || *str == '\0') {
        return 0;
    }
    while (*str != '\0') {
        size_t len = strcspn(str, ":");
        if (!take_entry(&parsed, str, len)) {
            return 0;
        }
        str += len;
        if (*str == ':') {
            str++;
            if (*str == '\0') {
                return 0; // a ':' with no name after it
            }
        }
    }
    if (parsed.count == 0) {
        return 0;
    }
    *list = parsed;
    return 1;
}
