// What a BIO_ADDR and a BIO_ADDRINFO hold (openssl/bio.h), for the two
// BIO files that open sockets.
#ifndef CHAPULIN_OPENSSL_BIO_ADDRESS_H
#define CHAPULIN_OPENSSL_BIO_ADDRESS_H

#include <netinet/in.h>
#include <sys/socket.h>

#include <openssl/bio.h>

union bio_addr_st {
    struct sockaddr generic;
    struct sockaddr_in v4;
    struct sockaddr_in6 v6;
};

struct bio_addrinfo_st {
    int family;
    int socktype;
    int protocol;
    socklen_t address_len;
    BIO_ADDR address;
    BIO_ADDRINFO *next;
};

// The length of the socket address addr holds, by its family.
socklen_t bio_address_len(const BIO_ADDR *addr);

#endif
