// What the layer takes from the operating system for chapulin, which
// takes nothing from it: random bytes, the time and the bytes of a file.
#ifndef CHAPULIN_OPENSSL_HOST_SYSTEM_H
#define CHAPULIN_OPENSSL_HOST_SYSTEM_H

#include <stddef.h>
#include <stdint.h>

// The longest file the layer reads, in bytes. A CA bundle of 150 roots is
// about 220 kB, so 16 MiB holds any bundle, chain or key a program names
// and stops a read of a file that never ends.
#define HOST_FILE_LEN_MAX ((size_t)16 * 1024 * 1024)

// Fills p with n random bytes from the operating system, the source of
// every ch_cfg.rand_bytes of the layer. It does not fail: a system that
// gives no bytes stops the program, as rand.h requires. io is unread.
void host_random(void *io, uint8_t *p, size_t n);

// Seconds since 1970-01-01T00:00:00Z, the clock of every ch_cfg of the
// layer. io is unread.
uint64_t host_seconds(void *io);
// Milliseconds since the same instant, for the age of a ticket.
uint64_t host_milliseconds(void);

// Reads the whole file at path into memory from OPENSSL_malloc, with a
// zero byte after it. Returns 1 with the bytes in *bytes and their count
// in *len, and the caller frees them with OPENSSL_clear_free(*bytes,
// *len + 1). Returns 0 with an error queued for a file it cannot open or
// read, an empty one, or one over HOST_FILE_LEN_MAX.
int host_read_file(const char *path, uint8_t **bytes, size_t *len);

#endif
