// The configurations of the device arm that every init call refuses, each
// beside one it takes (srv_cfg.h): the lengths of a CA key at their
// bounds, its algorithm, the buffer that holds its longest chain, the
// pins and their count, the buffer of the client's leaf, and a field beside a
// server that asks nothing.
//
// Included by test/srv_client_device_test.c alone, after its script.
#ifndef CH_TEST_SRV_CLIENT_DEVICE_CONFIG_TESTS_H
#define CH_TEST_SRV_CLIENT_DEVICE_CONFIG_TESTS_H

static ch_tls_priv config_session;

// Whether an init call takes cfg. With nothing to read, a configuration
// it takes fails as a connection that ended, and not with CH_EINVAL.
static int init_takes(const ch_cfg *cfg) {
    memset(&to_server, 0, sizeof to_server);
    memset(&to_client, 0, sizeof to_client);
    return ch_srv_accept(tls_public(&config_session), cfg) != CH_EINVAL;
}

// The configuration of a server that asks under s, with no client.
static ch_cfg asking(const script *s) {
    ch_cfg cfg;
    server_config(&cfg, s, CH_CLIENT_AUTH_OPTIONAL);
    cfg.recv = read_to_server;
    return cfg;
}

// Whether an init call takes cfg with a CA key of len bytes.
static int takes_key_len(ch_cfg cfg, size_t len) {
    cfg.srv.client_ca_key_len = len;
    return init_takes(&cfg);
}

// A CA key's length: 64 bytes for P-256, and for RSA 256 to 384 bytes in
// whole words of 8, with an odd last byte.
static void test_ca_key_lengths(void) {
    script s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    ch_cfg cfg = asking(&s);
    CHECK(init_takes(&cfg));
    CHECK(!takes_key_len(cfg, 63));
    CHECK(!takes_key_len(cfg, 65));
    CHECK(!takes_key_len(cfg, 0));

    // 0xff in every byte, so the key is odd at each length.
    static uint8_t odd[400];
    memset(odd, 0xff, sizeof odd);
    cfg.srv.client_ca_key = odd;
    cfg.srv.client_ca_algorithm = CH_CLIENT_CA_RSA_PSS;
    CHECK(takes_key_len(cfg, 256));
    CHECK(takes_key_len(cfg, 264));
    CHECK(takes_key_len(cfg, 384));
    CHECK(!takes_key_len(cfg, 248));
    CHECK(!takes_key_len(cfg, 392));
    CHECK(!takes_key_len(cfg, 257));
    CHECK(!takes_key_len(cfg, 260));
    CHECK(!takes_key_len(cfg, 64));
    CHECK(!takes_key_len(cfg, 0));
    // An even modulus is a provisioning mistake.
    odd[255] = 0xfe;
    CHECK(!takes_key_len(cfg, 256));
    CHECK(takes_key_len(cfg, 264));
    odd[255] = 0xff;

    // The algorithm: one of the two, and the one of the key's length.
    cfg.srv.client_ca_key_len = 256;
    cfg.srv.client_ca_algorithm = CH_CLIENT_CA_ECDSA_P256;
    CHECK(!init_takes(&cfg));
    cfg.srv.client_ca_algorithm = CH_CLIENT_CA_NONE;
    CHECK(!init_takes(&cfg));
    cfg.srv.client_ca_algorithm = 3;
    CHECK(!init_takes(&cfg));
    cfg.srv.client_ca_key_len = 64;
    CHECK(!init_takes(&cfg));
}

// The buffer of a server that names a CA key holds the longest
// Certificate message the key admits: the 8-byte head, two entries at the
// algorithm's cap behind 5 bytes each, and the 22 bytes of the record
// that completes the message. That is 8 + 2 * 773 + 22 = 1,576 bytes for
// P-256 and 8 + 2 * 1,541 + 22 = 3,112 for RSA. Pins set no such bound.
static void test_ca_key_buffer(void) {
    script s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    ch_cfg cfg = asking(&s);
    cfg.buf_len = 1576;
    CHECK(init_takes(&cfg));
    cfg.buf_len = 1575;
    CHECK(!init_takes(&cfg));
    s = under_ca_key(CH_CLIENT_CA_RSA_PSS);
    cfg = asking(&s);
    cfg.buf_len = 3112;
    CHECK(init_takes(&cfg));
    cfg.buf_len = 3111;
    CHECK(!init_takes(&cfg));
    s = under_pins(CH_CLIENT_CA_RSA_PSS, both_pins, 2);
    cfg = asking(&s);
    cfg.buf_len = CH_MIN_RXBUF;
    CHECK(init_takes(&cfg));
    // A pin beside a CA key lifts nothing of the key's bound.
    s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    s.pins = both_pins;
    s.pin_count = 2;
    cfg = asking(&s);
    cfg.buf_len = 1575;
    CHECK(!init_takes(&cfg));
}

// The pins and their count are both set or both clear, a key's length
// and algorithm need the key, and a server that asks names a key or a pin.
static void test_arm_fields(void) {
    script s = under_pins(CH_CLIENT_CA_ECDSA_P256, both_pins, 2);
    ch_cfg cfg = asking(&s);
    CHECK(init_takes(&cfg));
    ch_cfg changed = cfg;
    changed.srv.client_pin_count = 0;
    CHECK(!init_takes(&changed));
    changed = cfg;
    changed.srv.client_pins = NULL;
    CHECK(!init_takes(&changed));
    changed = cfg;
    changed.srv.client_ca_key_len = 64;
    CHECK(!init_takes(&changed));
    changed = cfg;
    changed.srv.client_ca_algorithm = CH_CLIENT_CA_ECDSA_P256;
    CHECK(!init_takes(&changed));
    changed = cfg;
    changed.srv.client_auth = 3;
    CHECK(!init_takes(&changed));
    // The arm keeps the client's leaf in the caller's buffer (docs/decisions.md 324).
    changed = cfg;
    changed.srv.client_leaf = NULL;
    CHECK(!init_takes(&changed));
    // Both pin fields clear leave no arm, and a CA key then names one.
    changed = cfg;
    changed.srv.client_pins = NULL;
    changed.srv.client_pin_count = 0;
    CHECK(!init_takes(&changed));
    changed.srv.client_auth = CH_CLIENT_AUTH_REQUIRED;
    CHECK(!init_takes(&changed));
    changed.srv.client_ca_key = clientv_ca_p256;
    changed.srv.client_ca_key_len = sizeof clientv_ca_p256;
    changed.srv.client_ca_algorithm = CH_CLIENT_CA_ECDSA_P256;
    CHECK(init_takes(&changed));
    changed.srv.client_pin_count = 1;
    CHECK(!init_takes(&changed));
    // The arm's own rule refuses a configuration that names neither a key
    // nor a pin. An init call asks it only where a field of the arm is
    // set, so this case calls it.
    changed = cfg;
    changed.srv.client_pins = NULL;
    changed.srv.client_pin_count = 0;
    CHECK(srv_client_device_unset(&changed.srv) == 0);
    changed.srv.client_leaf = NULL;
    CHECK(srv_client_device_unset(&changed.srv) == 1);
    CHECK(srv_client_device_config_ok(&changed) == 0);
    CHECK(srv_client_device_config_ok(&cfg) == 1);
}

// A server that asks for nothing sets no field of the arm.
static void test_fields_beside_none(void) {
    script s;
    memset(&s, 0, sizeof s);
    ch_cfg cfg;
    server_config(&cfg, &s, CH_CLIENT_AUTH_NONE);
    cfg.recv = read_to_server;
    CHECK(init_takes(&cfg));
    ch_cfg changed = cfg;
    changed.srv.client_ca_key = clientv_ca_p256;
    CHECK(!init_takes(&changed));
    changed = cfg;
    changed.srv.client_ca_key_len = sizeof clientv_ca_p256;
    CHECK(!init_takes(&changed));
    changed = cfg;
    changed.srv.client_ca_algorithm = CH_CLIENT_CA_ECDSA_P256;
    CHECK(!init_takes(&changed));
    changed = cfg;
    changed.srv.client_pins = both_pins;
    CHECK(!init_takes(&changed));
    changed = cfg;
    changed.srv.client_pin_count = 2;
    CHECK(!init_takes(&changed));
    static ch_client_leaf unused_leaf;
    changed = cfg;
    changed.srv.client_leaf = &unused_leaf;
    CHECK(!init_takes(&changed));
    // A whole arm beside a server that asks nothing.
    s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    server_config(&cfg, &s, CH_CLIENT_AUTH_NONE);
    cfg.recv = read_to_server;
    CHECK(!init_takes(&cfg));
    s = under_pins(CH_CLIENT_CA_ECDSA_P256, both_pins, 2);
    server_config(&cfg, &s, CH_CLIENT_AUTH_NONE);
    cfg.recv = read_to_server;
    CHECK(!init_takes(&cfg));
}

static void test_configurations(void) {
    test_ca_key_lengths();
    test_ca_key_buffer();
    test_arm_fields();
    test_fields_beside_none();
}

#endif
