// Addresses and sockets for a program that opens its own connection
// through the BIO calls (openssl/bio.h): getaddrinfo and the socket
// calls, each with OpenSSL's result. No TLS byte passes here.
#include "bio_types.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "bio_address.h"
#include "error_queue.h"

int BIO_lookup_ex(const char *host, const char *service, int lookup_type, int family, int socktype,
                  int protocol, BIO_ADDRINFO **res) {
    struct addrinfo hints = {0};
    struct addrinfo *found = NULL;
    hints.ai_family = family;
    hints.ai_socktype = socktype;
    hints.ai_protocol = protocol;
    hints.ai_flags = lookup_type == BIO_LOOKUP_SERVER ? AI_PASSIVE : 0;
    *res = NULL;
    if (getaddrinfo(host, service, &hints, &found) != 0 || found == NULL) {
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_SYS_LIB, "getaddrinfo found no address");
        return 0;
    }
    BIO_ADDRINFO *first = NULL;
    BIO_ADDRINFO **link = &first;
    for (const struct addrinfo *ai = found; ai != NULL; ai = ai->ai_next) {
        if (ai->ai_addrlen > sizeof(BIO_ADDR)) {
            continue;
        }
        BIO_ADDRINFO *entry = OPENSSL_zalloc(sizeof *entry);
        if (entry == NULL) {
            break;
        }
        entry->family = ai->ai_family;
        entry->socktype = ai->ai_socktype;
        entry->protocol = ai->ai_protocol;
        entry->address_len = ai->ai_addrlen;
        memcpy(&entry->address, ai->ai_addr, ai->ai_addrlen);
        *link = entry;
        link = &entry->next;
    }
    freeaddrinfo(found);
    *res = first;
    return first != NULL;
}

const BIO_ADDRINFO *BIO_ADDRINFO_next(const BIO_ADDRINFO *bai) {
    return bai != NULL ? bai->next : NULL;
}

int BIO_ADDRINFO_family(const BIO_ADDRINFO *bai) {
    return bai != NULL ? bai->family : 0;
}

int BIO_ADDRINFO_socktype(const BIO_ADDRINFO *bai) {
    return bai != NULL ? bai->socktype : 0;
}

int BIO_ADDRINFO_protocol(const BIO_ADDRINFO *bai) {
    return bai != NULL ? bai->protocol : 0;
}

const BIO_ADDR *BIO_ADDRINFO_address(const BIO_ADDRINFO *bai) {
    return bai != NULL ? &bai->address : NULL;
}

void BIO_ADDRINFO_free(BIO_ADDRINFO *bai) {
    while (bai != NULL) {
        BIO_ADDRINFO *next = bai->next;
        OPENSSL_free(bai);
        bai = next;
    }
}

socklen_t bio_address_len(const BIO_ADDR *addr) {
    return addr->generic.sa_family == AF_INET6 ? (socklen_t)sizeof addr->v6
                                               : (socklen_t)sizeof addr->v4;
}

int BIO_socket(int domain, int socktype, int protocol, int options) {
    (void)options;
    int sock = socket(domain, socktype, protocol);
    if (sock < 0) {
        ERRQ_PUT_SYSTEM(errno, "socket");
    }
    return sock;
}

static int set_option(int sock, int level, int name) {
    int on = 1;
    return setsockopt(sock, level, name, &on, sizeof on) == 0;
}

// Applies the BIO_SOCK_ bits that name a socket option. Returns 0 with
// the system's error queued when the system refuses one.
static int apply_options(int sock, int options) {
    int ok = 1;
    if (options & BIO_SOCK_NONBLOCK) {
        ok = ok && BIO_socket_nbio(sock, 1);
    }
    if (options & BIO_SOCK_KEEPALIVE) {
        ok = ok && set_option(sock, SOL_SOCKET, SO_KEEPALIVE);
    }
    if (options & BIO_SOCK_NODELAY) {
        ok = ok && set_option(sock, IPPROTO_TCP, TCP_NODELAY);
    }
    if (!ok) {
        ERRQ_PUT_SYSTEM(errno, "a socket option");
    }
    return ok;
}

int BIO_connect(int sock, const BIO_ADDR *addr, int options) {
    if (sock < 0 || addr == NULL || !apply_options(sock, options)) {
        return 0;
    }
    if (connect(sock, &addr->generic, bio_address_len(addr)) != 0) {
        if (!BIO_sock_should_retry(-1)) {
            ERRQ_PUT_SYSTEM(errno, "connect");
        }
        return 0;
    }
    return 1;
}

int BIO_bind(int sock, const BIO_ADDR *addr, int options) {
    if (sock < 0 || addr == NULL) {
        return 0;
    }
    if ((options & BIO_SOCK_REUSEADDR) && !set_option(sock, SOL_SOCKET, SO_REUSEADDR)) {
        ERRQ_PUT_SYSTEM(errno, "SO_REUSEADDR");
        return 0;
    }
    if (bind(sock, &addr->generic, bio_address_len(addr)) != 0) {
        ERRQ_PUT_SYSTEM(errno, "bind");
        return 0;
    }
    return 1;
}

int BIO_listen(int sock, const BIO_ADDR *addr, int options) {
    if (!BIO_bind(sock, addr, options) || !apply_options(sock, options & ~BIO_SOCK_NODELAY)) {
        return 0;
    }
    if (listen(sock, SOMAXCONN) != 0) {
        ERRQ_PUT_SYSTEM(errno, "listen");
        return 0;
    }
    return 1;
}

int BIO_accept_ex(int accept_sock, BIO_ADDR *addr, int options) {
    BIO_ADDR peer;
    socklen_t peer_len = sizeof peer;
    int sock = accept(accept_sock, &peer.generic, &peer_len);
    if (sock < 0) {
        if (!BIO_sock_should_retry(-1)) {
            ERRQ_PUT_SYSTEM(errno, "accept");
        }
        return -1;
    }
    if (addr != NULL) {
        *addr = peer;
    }
    if (!apply_options(sock, options)) {
        (void)close(sock);
        return -1;
    }
    return sock;
}

int BIO_closesocket(int sock) {
    return sock >= 0 && close(sock) == 0;
}

int BIO_socket_nbio(int fd, int mode) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return 0;
    }
    flags = mode ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
    return fcntl(fd, F_SETFL, flags) == 0;
}

int BIO_sock_non_fatal_error(int error) {
    return error == EAGAIN || error == EWOULDBLOCK || error == EINTR || error == EINPROGRESS ||
           error == EALREADY || error == ENOTCONN || error == EPROTO;
}

int BIO_sock_should_retry(int i) {
    return (i == 0 || i == -1) && BIO_sock_non_fatal_error(errno);
}
