// Post-handshake records that each end partway through a NewSessionTicket
// and carry the rest of the one before it, over the mock transport. Every
// such record adds bytes and finishes a ticket, so only a count of
// records bounds a run of them. Each one gives no application data, and
// one ch_read reads at most CH_NO_DATA_RECORDS_MAX records that give none
// (include/chapulin/tls.h). Included by session_tests.h after the mock
// helpers and session_post_tests.h's build_ticket_msg exist; not a
// standalone translation unit.
#ifndef CH_SESSION_SPLIT_TICKET_TESTS_H
#define CH_SESSION_SPLIT_TICKET_TESTS_H

// The records a test pushes at most, which the mock's 4,096 bytes hold
// with the data record after them.
#define SPLIT_TICKET_RECORDS_MAX 80

// Pushes records records of one stream of NewSessionTickets under server.
// The first carries a ticket and half of the next. Each later one carries
// the rest of a ticket and half of the next, so it ends partway through a
// message. With finish set, the last carries the rest of a ticket alone,
// and the stream ends with a whole message.
static void split_ticket_push(mock_io *m, rec_dir *server, size_t records, int finish) {
    static const uint8_t no_extensions[2] = {0, 0};
    uint8_t msg[64];
    size_t msg_len = build_ticket_msg(msg, sizeof msg, 3600, 1, no_extensions, 2);
    CHECK(msg_len % 2 == 0);
    size_t half = msg_len / 2;
    size_t pos = 0;
    for (size_t i = 0; i < records; i++) {
        size_t take = msg_len;
        if (i == 0) {
            take = msg_len + half;
        } else if (finish && i + 1 == records) {
            take = half;
        }
        uint8_t pt[96] = {0};
        CHECK(take > 0 && take <= sizeof pt);
        for (size_t j = 0; j < take; j++) {
            pt[j] = msg[(pos + j) % msg_len];
        }
        pos += take;
        mock_push(m, server, REC_HANDSHAKE, pt, take);
    }
}

// A connected session, records of split tickets, and data behind them.
// Returns ch_read's result and writes how many tickets reached the
// application through tickets, and ch_alert_sent's answer through alert.
static int read_split_tickets(size_t records, int finish, int *tickets, uint8_t *alert) {
    uint8_t secret[SHA256_LEN];
    ch_rand_bytes(secret, sizeof secret);
    rec_dir server;
    TEST_CPU_DIR(server);
    rec_dir_init(&server, secret);
    static mock_io m;
    memset(&m, 0, sizeof m);
    static uint8_t rxbuf[1024];
    static ch_tls_priv t;
    mock_session(&t, &m, rxbuf, sizeof rxbuf, secret, NULL);
    split_ticket_push(&m, &server, records, finish);
    mock_push(&m, &server, REC_APPDATA, (const uint8_t *)"hola", 4);
    uint8_t out[16];
    int rc = ch_read(tls_public(&t), out, sizeof out);
    CHECK(rc != 4 || memcmp(out, "hola", 4) == 0);
    *tickets = m.tickets;
    *alert = ch_alert_sent(tls_public(&t));
    return rc;
}

// A ch_read reads a split run and the data after it while the records
// stay inside the no-data limit. The run and the data record take two of its
// counts past the run's own records, so CH_NO_DATA_RECORDS_MAX - 2 records is the
// longest run that returns the data, and one record more fails the read
// with unexpected_message.
static void test_split_tickets_within_the_no_data_limit(void) {
    int tickets = 0;
    uint8_t alert = 0;
    size_t longest = CH_NO_DATA_RECORDS_MAX - 2;
    CHECK(read_split_tickets(longest, 1, &tickets, &alert) == 4);
    CHECK(tickets == (int)longest && alert == 0);
    CHECK(read_split_tickets(longest + 1, 1, &tickets, &alert) == CH_EPROTO);
    CHECK(alert == ALERT_UNEXPECTED_MESSAGE);
}

// A run that never ends a message within one record: the read stops at
// the no-data limit, after CH_NO_DATA_RECORDS_MAX records and as many tickets, and
// never reaches the data behind the run.
static void test_split_tickets_without_end(void) {
    int tickets = 0;
    uint8_t alert = 0;
    CHECK(read_split_tickets(SPLIT_TICKET_RECORDS_MAX, 0, &tickets, &alert) == CH_EPROTO);
    CHECK(alert == ALERT_UNEXPECTED_MESSAGE);
    CHECK(tickets == CH_NO_DATA_RECORDS_MAX);
}

#endif
