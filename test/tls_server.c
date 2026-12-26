// Host e2e server: this tree's ROLE=server object over TCP, for
// test/e2e.sh. It proves one ECDSA P-256 identity with the certificate and
// key it is given, issues a resumption ticket after every handshake, reads
// one line, answers it reversed the way s_server -rev does, and closes.
// It serves one connection after another until it is killed, and prints
// two lines per connection, whether the handshake resumed a ticket and
// the NamedGroup ch_tls.group reports, which are what the e2e tests read. Firmware replaces this
// file and nothing below it.
//
// Usage: tlsserver <cert.der> <priv-hex> <pub-hex>
//
// priv-hex is the 32-byte P-256 private scalar and pub-hex the 64-byte
// X||Y point, both as hex.
//
// Under PROFILE=cnsa2, bin/tlsserver_cnsa2 and its siblings, the usage is
// tlsserver <cert.der> <key.pem>: an ML-DSA-87 certificate and the PKCS #8
// key file OpenSSL writes, which ch_mldsa_key_from_pem expands into the
// one identity the profile holds (docs/decisions.md 162). Those binaries
// link the packaged object, so this file calls the public API alone.
//
// A host server outside the profile, bin/tlsserver_aes, also signs
// ML-DSA-87 (docs/decisions.md 180), and takes two more arguments for that
// identity: tlsserver <cert.der> <priv-hex> <pub-hex> [<mldsa.der>
// <mldsa.pem>]. With them the server proves itself with ML-DSA-87 to a
// client that offers mldsa87, and with ECDSA P-256 to every other.
//
// bin/tlsserver_client_auth, a ROLE=both TRUST=webpki object, asks its
// clients for a certificate when two environment variables are set
// (docs/decisions.md 257): CHSRV_CLIENT_CA names a PEM file of the roots a
// client's chain must reach, and CHSRV_CLIENT_AUTH is "optional" or
// "required". It then prints one more line per connection: the SHA-256 of
// the client's SubjectPublicKeyInfo and the index of the anchor, or that
// the client presented no certificate. Every server object outside the
// profile also asks on the device arm, when CHSRV_CLIENT_PINS or
// CHSRV_CLIENT_CA_KEY is set beside the mode
// (test/tls_server_client_device.h). The ticket key and the cookie
// key are drawn fresh at start, so tickets live as long as this process, and the clock is time(),
// which is what ch_cfg.now_seconds asks for.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdnoreturn.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "ch_assert.h"
#include "rand.h"
#include "session_convert.h"
#include "srv.h"
#include "srv_ticket.h"
#include "test_random.h"
#if defined(CH_SIGN_MLDSA) || defined(CH_TRUST_WEBPKI)
#include "pem_files.h"
#endif

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

// The clock every connection's init call reads: Unix time.
static uint64_t wall_clock(void *clock_io) {
    (void)clock_io;
    return (uint64_t)time(NULL);
}

static int io_send(void *io, const uint8_t *p, size_t n) {
    ssize_t wrote = write(*(const int *)io, p, n);
    return wrote > 0 ? (int)wrote : -1;
}

static int io_recv(void *io, uint8_t *p, size_t n) {
    ssize_t r = read(*(const int *)io, p, n);
    return r <= 0 ? -1 : (int)r;
}

// The hex reader: every server reads its clients' keys with it, and a
// server outside the profile reads its own key pair with it too.
static int nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

// Exactly n bytes of hex into out, or -1.
static int unhex_exact(const char *hex, uint8_t *out, size_t n) {
    if (strlen(hex) != 2 * n) {
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        int hi = nibble(hex[2 * i]);
        int lo = nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

#ifdef CH_PROFILE_CNSA2
// An ML-DSA-87 certificate is about 7.5 kB, and its key pair 4,896 and
// 2,592 bytes.
static uint8_t cert_der[8192];
static uint8_t priv[4896];
static uint8_t pub[2592];
static uint8_t key_pem[16384];
#else
static uint8_t cert_der[4096];
static uint8_t priv[32];
static uint8_t pub[64];
#endif
static uint8_t ticket_key[CH_SRV_TICKET_KEY_LEN];
static uint8_t cookie_key[32];
static uint8_t rxbuf[16384 + 256];

static int load_identity(char **argv, ch_cert *cert) {
    FILE *f = fopen(argv[1], "rb");
    if (f == NULL) {
        return -1;
    }
    size_t n = fread(cert_der, 1, sizeof cert_der, f);
    (void)fclose(f);
    if (n == 0 || n == sizeof cert_der) {
        return -1;
    }
    cert->der = cert_der;
    cert->len = n;
#ifdef CH_PROFILE_CNSA2
    f = fopen(argv[2], "rb");
    if (f == NULL) {
        return -1;
    }
    size_t pem_len = fread(key_pem, 1, sizeof key_pem, f);
    (void)fclose(f);
    int rc = ch_mldsa_key_from_pem(CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_AES, key_pem, pem_len,
                                   cert_der, n, priv, pub);
    memset(key_pem, 0, sizeof key_pem);
    return rc == CH_OK ? 0 : -1;
#else
    return unhex_exact(argv[2], priv, sizeof priv) != 0 ||
                   unhex_exact(argv[3], pub, sizeof pub) != 0
               ? -1
               : 0;
#endif
}

#if defined(CH_SIGN_MLDSA) && !defined(CH_PROFILE_CNSA2)
// The optional ML-DSA-87 identity of a host server: its certificate, and
// the key pair ch_mldsa_key_from_pem expands from the PKCS #8 file.
static uint8_t mldsa_cert_der[8192];
static uint8_t mldsa_priv[4896];
static uint8_t mldsa_pub[2592];
static uint8_t mldsa_key_pem[16384];
static ch_cert mldsa_chain[1];

static int load_mldsa(const char *cert_path, const char *key_path) {
    FILE *f = fopen(cert_path, "rb");
    if (f == NULL) {
        return -1;
    }
    size_t n = fread(mldsa_cert_der, 1, sizeof mldsa_cert_der, f);
    (void)fclose(f);
    f = fopen(key_path, "rb");
    if (n == 0 || n == sizeof mldsa_cert_der || f == NULL) {
        return -1;
    }
    size_t pem_len = fread(mldsa_key_pem, 1, sizeof mldsa_key_pem, f);
    (void)fclose(f);
    int rc = ch_mldsa_key_from_pem(CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_AES, mldsa_key_pem, pem_len,
                                   mldsa_cert_der, n, mldsa_priv, mldsa_pub);
    memset(mldsa_key_pem, 0, sizeof mldsa_key_pem);
    mldsa_chain[0].der = mldsa_cert_der;
    mldsa_chain[0].len = n;
    return rc == CH_OK ? 0 : -1;
}

// Sets the mldsa87 slot when the command line named the identity.
static void set_mldsa(ch_cfg *cfg) {
    if (mldsa_chain[0].len == 0) {
        return;
    }
    ch_identity *id = &cfg->srv.mldsa87;
    id->chain = mldsa_chain;
    id->chain_count = 1;
    id->priv = mldsa_priv;
    id->priv_len = sizeof mldsa_priv;
    id->pub = mldsa_pub;
    id->pub_len = sizeof mldsa_pub;
}
#else
static void set_mldsa(ch_cfg *cfg) {
    (void)cfg;
}
#endif

#ifdef CH_TRUST_WEBPKI
// What a server that asks its clients for a certificate holds: the roots
// of CHSRV_CLIENT_CA, the mode of CHSRV_CLIENT_AUTH, and a buffer for the
// client's certificates. client_auth_mode stays CH_CLIENT_AUTH_NONE when
// either variable is unset.
#define CLIENT_ROOTS_MAX 4
static uint8_t client_ca_pem[8192];
static uint8_t client_ca_der[8192];
static ch_trust_anchor client_anchors[CLIENT_ROOTS_MAX];
static size_t client_anchor_count;
static uint8_t client_auth_mode;
static uint8_t client_buffer[sizeof rxbuf];

static int load_client_auth(void) {
    const char *path = getenv("CHSRV_CLIENT_CA");
    const char *mode = getenv("CHSRV_CLIENT_AUTH");
    if (path == NULL || mode == NULL) {
        return 0;
    }
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return -1;
    }
    size_t pem_len = fread(client_ca_pem, 1, sizeof client_ca_pem, f);
    (void)fclose(f);
    if (ch_anchors_from_pem(client_ca_pem, pem_len, client_ca_der, sizeof client_ca_der,
                            client_anchors, CLIENT_ROOTS_MAX, &client_anchor_count) != CH_OK) {
        return -1;
    }
    client_auth_mode =
        strcmp(mode, "required") == 0 ? CH_CLIENT_AUTH_REQUIRED : CH_CLIENT_AUTH_OPTIONAL;
    return 0;
}

static void set_client_auth(ch_cfg *cfg) {
    if (client_auth_mode == CH_CLIENT_AUTH_NONE) {
        return;
    }
    cfg->srv.client_auth = client_auth_mode;
    cfg->srv.client_anchors = client_anchors;
    cfg->srv.client_anchor_count = client_anchor_count;
    cfg->peer_chain = client_buffer;
    cfg->peer_chain_cap = sizeof client_buffer;
}
#else
static void set_client_auth(ch_cfg *cfg) {
    (void)cfg;
}
#endif

#include "tls_server_client_device.h"

// Loads how the server trusts a client, on either arm. Returns 0, or -1
// after it names the variables that it cannot load.
static int load_client_trust(void) {
#ifdef CH_TRUST_WEBPKI
    if (load_client_auth() != 0) {
        (void)fprintf(stderr, "tlsserver: CHSRV_CLIENT_CA and CHSRV_CLIENT_AUTH name no client "
                              "roots and mode this server can load\n");
        return -1;
    }
#endif
    if (load_device_client_auth() != 0) {
        (void)fprintf(stderr, "tlsserver: CHSRV_CLIENT_PINS or CHSRV_CLIENT_CA_KEY is not hex "
                              "that this server can load\n");
        return -1;
    }
    return 0;
}

// The one identity the configuration proves itself with: ECDSA P-256, or
// ML-DSA-87 under PROFILE=cnsa2. A host server adds its optional
// ML-DSA-87 identity through set_mldsa.
static void set_identity(ch_cfg *cfg, const ch_cert *chain) {
#ifdef CH_PROFILE_CNSA2
    ch_identity *id = &cfg->srv.mldsa87;
#else
    ch_identity *id = &cfg->srv.ecdsa_p256;
#endif
    id->chain = chain;
    id->chain_count = 1;
    id->priv = priv;
    id->priv_len = sizeof priv;
    id->pub = pub;
    id->pub_len = sizeof pub;
}

// Reads one line, answers it reversed with its newline kept last, and
// closes. A client that closes first gets nothing.
static void echo_reversed(ch_tls_priv *t) {
    uint8_t line[512];
    int n = ch_read(tls_public(t), line, sizeof line);
    if (n > 0) {
        size_t len = (size_t)n;
        size_t body = line[len - 1] == '\n' ? len - 1 : len;
        for (size_t i = 0; i < body / 2; i++) {
            uint8_t c = line[i];
            line[i] = line[body - 1 - i];
            line[body - 1 - i] = c;
        }
        // The server closes after the reply whether or not it went out, so
        // the result changes nothing. gcc warns on a (void) cast of a
        // CH_MUST_USE call (result.h), so the result goes to a variable.
        int rc = ch_write(tls_public(t), line, len);
        (void)rc;
    }
    ch_close(tls_public(t));
}

// A refused connection's last reads: at most DRAIN_READS_MAX, each of at
// most DRAIN_SECONDS.
#define DRAIN_READS_MAX 64
#define DRAIN_SECONDS 2

// Closes a connection whose handshake failed. The session sent its alert,
// but the client may have sent data after its Finished that this server
// never read. A close with unread bytes sends a reset, and the reset can
// discard the alert before the client reads it. So the server ends its
// side first and reads until the client closes.
static void close_after_refusal(int fd) {
    struct timeval wait = {.tv_sec = DRAIN_SECONDS, .tv_usec = 0};
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof wait);
    (void)shutdown(fd, SHUT_WR);
    uint8_t scrap[512];
    for (int i = 0; i < DRAIN_READS_MAX; i++) {
        if (read(fd, scrap, sizeof scrap) <= 0) {
            break;
        }
    }
    (void)close(fd);
}

static int listen_any(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof addr;
    if (fd < 0 || bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0 || listen(fd, 8) != 0 ||
        getsockname(fd, (struct sockaddr *)&addr, &len) != 0) {
        return -1;
    }
    // The line test/e2e.sh reads the port from, in s_server's own shape.
    (void)printf("ACCEPT 127.0.0.1:%u\n", (unsigned)ntohs(addr.sin_port));
    (void)fflush(stdout);
    return fd;
}

// The set of groups CHSRV_GROUPS names, hex code points between commas,
// such as "0017,001d" (docs/decisions.md 260). With no variable the
// server holds every group its build holds.
#define SERVER_GROUPS_MAX 5 // the five groups a host server object holds
static uint16_t server_groups[SERVER_GROUPS_MAX];
static size_t server_group_count;

static int load_groups(void) {
    const char *text = getenv("CHSRV_GROUPS");
    if (text == NULL) {
        return 0;
    }
    while (*text != '\0' && server_group_count < SERVER_GROUPS_MAX) {
        char *end = NULL;
        unsigned long code = strtoul(text, &end, 16);
        if (end == text || code > 0xffff || (*end != ',' && *end != '\0')) {
            return -1;
        }
        server_groups[server_group_count++] = (uint16_t)code;
        text = *end == ',' ? end + 1 : end;
    }
    return *text == '\0' ? 0 : -1;
}

static void set_groups(ch_cfg *cfg) {
    if (server_group_count != 0) {
        cfg->srv.groups = server_groups;
        cfg->srv.group_count = server_group_count;
    }
}

int main(int argc, char **argv) {
    static ch_cert chain[1];
#ifdef CH_PROFILE_CNSA2
    int args_want = 3;
#else
    int args_want = 4;
#endif
#if defined(CH_SIGN_MLDSA) && !defined(CH_PROFILE_CNSA2)
    if (argc == args_want + 2 && load_mldsa(argv[4], argv[5]) == 0) {
        argc = args_want;
    }
#endif
    if (argc != args_want || load_identity(argv, &chain[0]) != 0) {
        (void)fprintf(stderr, "usage: tlsserver <cert.der> <priv-hex> <pub-hex> [<mldsa.der> "
                              "<mldsa.pem>], or under PROFILE=cnsa2 <cert.der> <key.pem>\n");
        return 2;
    }
    if (load_client_trust() != 0) {
        return 2;
    }
    if (load_groups() != 0) {
        (void)fprintf(stderr, "tlsserver: CHSRV_GROUPS is not hex code points between commas\n");
        return 2;
    }
    ch_rand_bytes(ticket_key, sizeof ticket_key);
    ch_rand_bytes(cookie_key, sizeof cookie_key);
    // The boot-time check srv.h asks for: the key signs, and what it signs
    // verifies under the public key beside it.
    ch_cfg boot;
    memset(&boot, 0, sizeof boot);
    set_identity(&boot, chain);
    set_mldsa(&boot);
    boot.srv.cookie_key = cookie_key;
    boot.srv.ticket_key = ticket_key;
#ifdef CH_CPU_RUNTIME
    // ch_srv_check refuses a host object's configuration that does not
    // describe the CPU, as ch_srv_accept does below (cpu_cfg.h).
    boot.cpu = CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_AES;
#endif
    if (ch_srv_check(&boot) != CH_OK) {
        (void)fprintf(stderr, "tlsserver: the key pair does not sign and verify\n");
        return 2;
    }
    int lfd = listen_any();
    if (lfd < 0) {
        perror("listen");
        return 1;
    }
    for (;;) {
        int fd = accept(lfd, NULL, NULL);
        if (fd < 0) {
            continue;
        }
        struct timeval tv = {10, 0};
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        ch_cfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.buf = rxbuf;
        cfg.buf_len = sizeof rxbuf;
        cfg.send = io_send;
        cfg.recv = io_recv;
        cfg.io = &fd;
        set_identity(&cfg, chain);
        set_mldsa(&cfg);
        cfg.srv.cookie_key = cookie_key;
        cfg.srv.ticket_key = ticket_key;
        cfg.now_seconds = wall_clock;
        set_client_auth(&cfg);
        set_device_client_auth(&cfg);
        set_groups(&cfg);
#ifdef CH_CPU_RUNTIME
        // bin/tlsserver_aes, a host object, runs on a CPU with the AES
        // instructions, and e2e drives its AES-GCM suites (cpu_cfg.h).
        cfg.cpu = CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_AES;
#endif
        static ch_tls_priv t;
        int rc = ch_srv_accept(tls_public(&t), &cfg);
        if (rc == CH_OK) {
            (void)printf("handshake: %s\n", t.psk_selected ? "resumed" : "full");
            (void)printf("group: 0x%04x\n", (unsigned)t.group);
            (void)printf("suite: 0x%04x\n", (unsigned)t.suite);
            (void)printf("sigalg: 0x%04x\n", (unsigned)t.sigalg);
            print_client(&t);
            (void)fflush(stdout);
            echo_reversed(&t);
            (void)close(fd);
        } else {
            (void)printf("handshake failed: %d\n", rc);
            (void)fflush(stdout);
            close_after_refusal(fd);
        }
    }
}
