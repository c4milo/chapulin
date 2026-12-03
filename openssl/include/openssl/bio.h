// BIO: the object libssl reads and writes bytes through. A program gives
// an SSL a BIO for each direction, and the layer moves TLS records
// through them (docs/openssl.md, "Input and output").
//
// The layer holds five kinds: a socket, memory, a file to read, one half
// of a pair, and a socket that accepts connections. A program writes a kind of its own
// with BIO_meth_new, which is how it puts its own event loop under an
// SSL. chapulin does no input or output: every byte that enters or
// leaves the layer goes through one of these.
#ifndef OPENSSL_BIO_H
#define OPENSSL_BIO_H

#include <stdarg.h>
#include <stdio.h>

#include <openssl/bioerr.h>
#include <openssl/crypto.h>
#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

// The kinds, by OpenSSL's numbers. A kind a program makes takes a number
// from BIO_get_new_index and sets BIO_TYPE_SOURCE_SINK beside it.
#define BIO_TYPE_DESCRIPTOR 0x0100
#define BIO_TYPE_FILTER 0x0200
#define BIO_TYPE_SOURCE_SINK 0x0400
#define BIO_TYPE_NONE 0
#define BIO_TYPE_MEM (1 | BIO_TYPE_SOURCE_SINK)
#define BIO_TYPE_FILE (2 | BIO_TYPE_SOURCE_SINK)
#define BIO_TYPE_SOCKET (5 | BIO_TYPE_SOURCE_SINK | BIO_TYPE_DESCRIPTOR)
#define BIO_TYPE_ACCEPT (13 | BIO_TYPE_SOURCE_SINK | BIO_TYPE_DESCRIPTOR)
#define BIO_TYPE_BIO (19 | BIO_TYPE_SOURCE_SINK)
#define BIO_TYPE_START 128
#define BIO_TYPE_MASK 0xFF

#define BIO_NOCLOSE 0x00
#define BIO_CLOSE 0x01

// The mode of a file BIO_s_file opens.
#define BIO_FP_READ 0x02

// What BIO_ctrl takes as its command.
#define BIO_CTRL_RESET 1
#define BIO_CTRL_EOF 2
#define BIO_CTRL_INFO 3
#define BIO_CTRL_GET_CLOSE 8
#define BIO_CTRL_SET_CLOSE 9
#define BIO_CTRL_PENDING 10
#define BIO_CTRL_FLUSH 11
// The control that copies a BIO's state into a copy of the BIO. The layer
// copies no BIO and sends it to none, so a kind's ctrl never sees it.
#define BIO_CTRL_DUP 12
#define BIO_CTRL_WPENDING 13

#define BIO_C_DO_STATE_MACHINE 101
#define BIO_C_SET_NBIO 102
#define BIO_C_SET_FD 104
#define BIO_C_GET_FD 105
#define BIO_C_SET_FILENAME 108
#define BIO_C_GET_BUF_MEM_PTR 115
#define BIO_C_SET_ACCEPT 118
#define BIO_C_GET_ACCEPT 124
#define BIO_C_SET_BUF_MEM_EOF_RETURN 130
#define BIO_C_SET_BIND_MODE 131
#define BIO_C_GET_BIND_MODE 132
#define BIO_C_SET_WRITE_BUF_SIZE 136
#define BIO_C_GET_WRITE_BUF_SIZE 137
#define BIO_C_GET_WRITE_GUARANTEE 140
#define BIO_C_GET_READ_REQUEST 141
#define BIO_C_SHUTDOWN_WR 142

// Why a read or a write moved no byte. BIO_FLAGS_SHOULD_RETRY says the
// same call can succeed later, and one of the other three says what the
// BIO waits for.
#define BIO_FLAGS_READ 0x01
#define BIO_FLAGS_WRITE 0x02
#define BIO_FLAGS_IO_SPECIAL 0x04
#define BIO_FLAGS_RWS (BIO_FLAGS_READ | BIO_FLAGS_WRITE | BIO_FLAGS_IO_SPECIAL)
#define BIO_FLAGS_SHOULD_RETRY 0x08
#define BIO_FLAGS_MEM_RDONLY 0x200
#define BIO_FLAGS_IN_EOF 0x800

#define BIO_RR_CONNECT 0x02
#define BIO_RR_ACCEPT 0x03

// The options of BIO_socket, BIO_connect, BIO_bind, BIO_listen and
// BIO_accept_ex.
#define BIO_SOCK_REUSEADDR 0x01
#define BIO_SOCK_V6_ONLY 0x02
#define BIO_SOCK_KEEPALIVE 0x04
#define BIO_SOCK_NONBLOCK 0x08
#define BIO_SOCK_NODELAY 0x10

#define BIO_BIND_NORMAL 0
#define BIO_BIND_REUSEADDR BIO_SOCK_REUSEADDR
#define BIO_BIND_REUSEADDR_IF_UNUSED BIO_SOCK_REUSEADDR

// Makes a BIO of the kind type names, with one reference. Returns NULL
// when the allocation fails or the kind's create call refuses.
BIO *BIO_new(const BIO_METHOD *type);
// Drops one reference, and frees the BIO with the last. Returns 1, or 0
// for a NULL a. BIO_free_all does it for a and every BIO behind it.
int BIO_free(BIO *a);
void BIO_free_all(BIO *a);
void BIO_vfree(BIO *a);
int BIO_up_ref(BIO *a);

// Reads up to dlen bytes into data, or writes dlen bytes from it.
// Returns the bytes moved, 1 or more. Returns 0 or -1 when none moved,
// and BIO_should_retry then tells a call to make again from an end or a
// failure. Returns -2 for a kind that has no such call.
int BIO_read(BIO *b, void *data, int dlen);
int BIO_write(BIO *b, const void *data, int dlen);
// The same, with the count in *readbytes or *written. Returns 1 when one
// byte or more moved, and 0 otherwise.
int BIO_read_ex(BIO *b, void *data, size_t dlen, size_t *readbytes);
int BIO_write_ex(BIO *b, const void *data, size_t dlen, size_t *written);
int BIO_puts(BIO *bp, const char *buf);
// Writes text to the BIO as printf formats it. Returns the bytes
// written, or -1 with an error queued where the text did not format, an
// allocation failed or the BIO took no write.
#ifdef __GNUC__
int BIO_printf(BIO *bio, const char *format, ...) __attribute__((__format__(__printf__, 2, 3)));
#else
int BIO_printf(BIO *bio, const char *format, ...);
#endif

long BIO_ctrl(BIO *bp, int cmd, long larg, void *parg);
long BIO_int_ctrl(BIO *bp, int cmd, long larg, int iarg);
void *BIO_ptr_ctrl(BIO *bp, int cmd, long larg);
size_t BIO_ctrl_pending(BIO *b);
size_t BIO_ctrl_wpending(BIO *b);

#define BIO_reset(b) (int)BIO_ctrl(b, BIO_CTRL_RESET, 0, NULL)
#define BIO_flush(b) (int)BIO_ctrl(b, BIO_CTRL_FLUSH, 0, NULL)
#define BIO_pending(b) (int)BIO_ctrl(b, BIO_CTRL_PENDING, 0, NULL)
#define BIO_wpending(b) (int)BIO_ctrl(b, BIO_CTRL_WPENDING, 0, NULL)
#define BIO_set_close(b, c) (int)BIO_ctrl(b, BIO_CTRL_SET_CLOSE, (c), NULL)
#define BIO_get_close(b) (int)BIO_ctrl(b, BIO_CTRL_GET_CLOSE, 0, NULL)
// 1 once the BIO's input ended: the peer closed a socket, or a memory
// BIO holds no more bytes. The 4.x line makes it a call.
#if CH_OPENSSL_API >= 4
int BIO_eof(BIO *b);
#else
#define BIO_eof(b) (int)BIO_ctrl(b, BIO_CTRL_EOF, 0, NULL)
#endif

void BIO_set_flags(BIO *b, int flags);
void BIO_clear_flags(BIO *b, int flags);
int BIO_test_flags(const BIO *b, int flags);

#define BIO_get_flags(b) BIO_test_flags(b, ~(0x0))
#define BIO_set_retry_special(b) BIO_set_flags(b, (BIO_FLAGS_IO_SPECIAL | BIO_FLAGS_SHOULD_RETRY))
#define BIO_set_retry_read(b) BIO_set_flags(b, (BIO_FLAGS_READ | BIO_FLAGS_SHOULD_RETRY))
#define BIO_set_retry_write(b) BIO_set_flags(b, (BIO_FLAGS_WRITE | BIO_FLAGS_SHOULD_RETRY))
#define BIO_clear_retry_flags(b) BIO_clear_flags(b, (BIO_FLAGS_RWS | BIO_FLAGS_SHOULD_RETRY))
#define BIO_get_retry_flags(b) BIO_test_flags(b, (BIO_FLAGS_RWS | BIO_FLAGS_SHOULD_RETRY))
#define BIO_should_read(a) BIO_test_flags(a, BIO_FLAGS_READ)
#define BIO_should_write(a) BIO_test_flags(a, BIO_FLAGS_WRITE)
#define BIO_should_io_special(a) BIO_test_flags(a, BIO_FLAGS_IO_SPECIAL)
#define BIO_retry_type(a) BIO_test_flags(a, BIO_FLAGS_RWS)
#define BIO_should_retry(a) BIO_test_flags(a, BIO_FLAGS_SHOULD_RETRY)

// Why a BIO that asked for BIO_FLAGS_IO_SPECIAL waits, a BIO_RR_ value.
int BIO_get_retry_reason(BIO *bio);
void BIO_set_retry_reason(BIO *bio, int reason);

// A chain. BIO_push puts append behind b and returns b. BIO_pop takes b
// out of its chain and returns the BIO that was behind it, or NULL. An
// accept BIO keeps each connection it accepted behind it, so BIO_pop of
// the accept BIO returns that connection's socket BIO.
BIO *BIO_push(BIO *b, BIO *append);
BIO *BIO_pop(BIO *b);
BIO *BIO_next(BIO *b);

int BIO_method_type(const BIO *b);
const char *BIO_method_name(const BIO *b);

// What a kind a program wrote keeps in each of its BIOs.
void BIO_set_data(BIO *a, void *ptr);
void *BIO_get_data(BIO *a);
void BIO_set_init(BIO *a, int init);
int BIO_get_init(BIO *a);
void BIO_set_shutdown(BIO *a, int shut);
int BIO_get_shutdown(BIO *a);

// A kind of the program's own. BIO_meth_new allocates one, and each
// BIO_meth_set_ call gives it one call and returns 1. A kind with a
// write_ex or a read_ex call is asked through that call first.
int BIO_get_new_index(void);
BIO_METHOD *BIO_meth_new(int type, const char *name);
void BIO_meth_free(BIO_METHOD *biom);
int BIO_meth_set_write(BIO_METHOD *biom, int (*write)(BIO *, const char *, int));
int BIO_meth_set_write_ex(BIO_METHOD *biom, int (*bwrite)(BIO *, const char *, size_t, size_t *));
int BIO_meth_set_read(BIO_METHOD *biom, int (*read)(BIO *, char *, int));
int BIO_meth_set_read_ex(BIO_METHOD *biom, int (*bread)(BIO *, char *, size_t, size_t *));
int BIO_meth_set_puts(BIO_METHOD *biom, int (*puts)(BIO *, const char *));
int BIO_meth_set_ctrl(BIO_METHOD *biom, long (*ctrl)(BIO *, int, long, void *));
int BIO_meth_set_create(BIO_METHOD *biom, int (*create)(BIO *));
int BIO_meth_set_destroy(BIO_METHOD *biom, int (*destroy)(BIO *));

// A socket the program opened. The BIO reads with read() and writes with
// write(), and sets its retry flags when the socket would block.
// close_flag is BIO_CLOSE for a BIO that closes the socket when it is
// freed, and BIO_NOCLOSE for one that leaves it open.
const BIO_METHOD *BIO_s_socket(void);
BIO *BIO_new_socket(int sock, int close_flag);
#define BIO_set_fd(b, fd, c) BIO_int_ctrl(b, BIO_C_SET_FD, c, fd)
#define BIO_get_fd(b, c) BIO_ctrl(b, BIO_C_GET_FD, 0, (char *)(c))

// Bytes in memory. A write adds to the BIO's bytes and a read takes them
// from the front. A read of an empty BIO returns -1 with a retry flag,
// or the value BIO_set_mem_eof_return gave. BIO_new_mem_buf reads len
// bytes at buf, which the caller keeps valid, and takes no write. A len
// of -1 reads to buf's terminator. BIO_get_mem_data points *pp at the
// bytes and returns their count. BIO_get_mem_ptr points *pp at the BIO's
// BUF_MEM (openssl/buffer.h), which names the same bytes and their
// count as they are at the call, and returns 1. The BUF_MEM belongs to
// the BIO, and a later write to the BIO may move the bytes.
const BIO_METHOD *BIO_s_mem(void);
BIO *BIO_new_mem_buf(const void *buf, int len);
#define BIO_get_mem_data(b, pp) BIO_ctrl(b, BIO_CTRL_INFO, 0, (char *)(pp))
#define BIO_get_mem_ptr(b, pp) BIO_ctrl(b, BIO_C_GET_BUF_MEM_PTR, 0, (char *)(pp))
#define BIO_set_mem_eof_return(b, v) BIO_ctrl(b, BIO_C_SET_BUF_MEM_EOF_RETURN, v, NULL)

// A file the BIO opens to read. BIO_read_filename opens name, and the
// BIO closes the file when it is freed. A read returns 0 at the file's
// end. The layer opens a file to read alone: BIO_C_SET_FILENAME refuses
// a mode that writes. Each returns 1, or 0 with an error queued:
// BIO_R_NO_SUCH_FILE for a file that does not exist.
const BIO_METHOD *BIO_s_file(void);
#define BIO_read_filename(b, name)                                                                 \
    (int)BIO_ctrl(b, BIO_C_SET_FILENAME, BIO_CLOSE | BIO_FP_READ, (char *)(name))

// Two BIOs joined back to back: bytes written to one are read from the
// other. Each direction holds writebuf bytes, or 17 KiB for a 0. A
// write to a full half and a read of an empty one return -1 with a
// retry flag. Returns 1, or 0 when the allocation fails.
const BIO_METHOD *BIO_s_bio(void);
int BIO_new_bio_pair(BIO **bio1, size_t writebuf1, BIO **bio2, size_t writebuf2);
#define BIO_get_write_guarantee(b) (int)BIO_ctrl(b, BIO_C_GET_WRITE_GUARANTEE, 0, NULL)
#define BIO_get_read_request(b) (int)BIO_ctrl(b, BIO_C_GET_READ_REQUEST, 0, NULL)
#define BIO_shutdown_wr(b) (int)BIO_ctrl(b, BIO_C_SHUTDOWN_WR, 0, NULL)

// A socket that accepts connections on host_port: "port", "host:port" or
// "[host]:port", where a host of "*" is every address. The first
// BIO_do_accept makes the socket, binds it and listens. Each later one
// accepts one connection and puts its socket BIO behind the accept BIO,
// for BIO_pop to take. Each returns 1, or 0 or less with an error queued.
const BIO_METHOD *BIO_s_accept(void);
BIO *BIO_new_accept(const char *host_port);
#define BIO_do_handshake(b) BIO_ctrl(b, BIO_C_DO_STATE_MACHINE, 0, NULL)
#define BIO_do_accept(b) BIO_do_handshake(b)
#define BIO_set_bind_mode(b, mode) BIO_ctrl(b, BIO_C_SET_BIND_MODE, mode, NULL)
#define BIO_get_bind_mode(b) BIO_ctrl(b, BIO_C_GET_BIND_MODE, 0, NULL)
#define BIO_set_nbio(b, n) BIO_ctrl(b, BIO_C_SET_NBIO, (n), NULL)

// Addresses and sockets, over getaddrinfo and the socket calls.
typedef union bio_addr_st BIO_ADDR;
typedef struct bio_addrinfo_st BIO_ADDRINFO;

enum BIO_lookup_type { BIO_LOOKUP_CLIENT, BIO_LOOKUP_SERVER };

// Looks host and service up, and points *res at a list the caller frees
// with BIO_ADDRINFO_free. family is AF_UNSPEC, AF_INET or AF_INET6.
// Returns 1, or 0 with an error queued.
int BIO_lookup_ex(const char *host, const char *service, int lookup_type, int family, int socktype,
                  int protocol, BIO_ADDRINFO **res);
const BIO_ADDRINFO *BIO_ADDRINFO_next(const BIO_ADDRINFO *bai);
int BIO_ADDRINFO_family(const BIO_ADDRINFO *bai);
int BIO_ADDRINFO_socktype(const BIO_ADDRINFO *bai);
int BIO_ADDRINFO_protocol(const BIO_ADDRINFO *bai);
const BIO_ADDR *BIO_ADDRINFO_address(const BIO_ADDRINFO *bai);
void BIO_ADDRINFO_free(BIO_ADDRINFO *bai);

// Each returns the socket, or 1, and -1 or 0 with an error queued.
// options holds BIO_SOCK_ bits. BIO_closesocket returns 1, or 0 when the
// close fails.
int BIO_socket(int domain, int socktype, int protocol, int options);
int BIO_connect(int sock, const BIO_ADDR *addr, int options);
int BIO_bind(int sock, const BIO_ADDR *addr, int options);
int BIO_listen(int sock, const BIO_ADDR *addr, int options);
int BIO_accept_ex(int accept_sock, BIO_ADDR *addr, int options);
int BIO_closesocket(int sock);
// Makes fd non-blocking for a mode of 1 and blocking for 0. Returns 1,
// or 0 when the system refuses.
int BIO_socket_nbio(int fd, int mode);
// 1 when a socket call that returned i failed with an errno that says
// to make the call again: EAGAIN, EWOULDBLOCK, EINTR and EINPROGRESS
// among them.
int BIO_sock_should_retry(int i);
int BIO_sock_non_fatal_error(int error);

#ifdef __cplusplus
}
#endif
#endif
