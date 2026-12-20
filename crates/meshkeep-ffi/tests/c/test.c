/* Host test of the C ABI: links the static library and drives a depot and a
 * member through the header alone. Time is a value the test passes in; the
 * random source is a fixed-seed generator; nothing waits. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "meshkeep.h"
#include "fixtures.h"

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, \
                    #cond);                                                  \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

static uint64_t seed = 0x5eed005500c0ffeeULL;
static unsigned long live_allocs;

static void on_random(void *ctx, uint8_t *dest, size_t len) {
    (void)ctx;
    for (size_t i = 0; i < len; i++) {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        dest[i] = (uint8_t)seed;
    }
}

static void *on_alloc(void *ctx, size_t size, size_t align) {
    (void)ctx;
    void *p = NULL;
    if (align < sizeof(void *)) align = sizeof(void *);
    if (posix_memalign(&p, align, size) != 0) return NULL;
    live_allocs++;
    return p;
}

static void on_free(void *ctx, void *ptr, size_t size, size_t align) {
    (void)ctx; (void)size; (void)align;
    live_allocs--;
    free(ptr);
}

static void on_log(void *ctx, uint8_t level, const char *msg, size_t len) {
    (void)ctx;
    fprintf(stderr, "log %u: %.*s\n", level, (int)len, msg);
}

static void on_panic(void *ctx, const char *msg, size_t len) {
    (void)ctx;
    fprintf(stderr, "panic: %.*s\n", (int)len, msg);
    abort();
}

static mk_now at(uint64_t ms) {
    mk_now n = { ms, 1800000000u };
    return n;
}

static mk_platform platform(const mk_storage_ops *store) {
    mk_platform p;
    memset(&p, 0, sizeof p);
    p.size = sizeof p;
    p.random = on_random;
    p.alloc = on_alloc;
    p.free = on_free;
    p.heap_budget = 8u << 20;
    p.log = on_log;
    p.panic = on_panic;
    p.store = store;
    memcpy(p.own_prefix, FIX_OWN_PREFIX, 4);
    return p;
}

/* Answers every persist and counts events, until nothing is waiting. */
static int drain(mk_core *c, uint64_t ms, int *events) {
    uint8_t kind, key[MK_KEY_LEN], buf[MK_RECORD_MAX];
    size_t len;
    int persists = 0;
    for (;;) {
        int32_t r = mk_poll_output(c, &kind, key, buf, sizeof buf, &len);
        CHECK(r >= 0);
        if (r == 0) break;
        if (kind == MK_OUT_PERSIST) {
            persists++;
            CHECK(mk_persist_done(c, at(ms), true) == MK_OK);
        } else {
            CHECK(kind == MK_OUT_EVENT);
            CHECK(len >= 2 && buf[0] == MK_FORMAT);
            if (events) (*events)++;
        }
    }
    return persists;
}

#define MJ_FILE_CAP 4096u

typedef struct {
    uint8_t files[2][MJ_FILE_CAP];
    size_t len[2];
} mem_journal;

static int32_t mj_len(void *ctx, uint8_t file) {
    mem_journal *s = (mem_journal *)ctx;
    if (file > 1) return -1;
    return (int32_t)s->len[file];
}

static int32_t mj_read(void *ctx, uint8_t file, uint32_t off, uint8_t *buf, size_t len) {
    mem_journal *s = (mem_journal *)ctx;
    if (file > 1 || off > s->len[file] || len > s->len[file] - off) return -1;
    if (len != 0) memcpy(buf, s->files[file] + off, len);
    return 0;
}

static int32_t mj_append(void *ctx, uint8_t file, const uint8_t *buf, size_t len) {
    mem_journal *s = (mem_journal *)ctx;
    if (file > 1 || len > MJ_FILE_CAP - s->len[file]) return -1;
    if (len != 0) memcpy(s->files[file] + s->len[file], buf, len);
    s->len[file] += len;
    return 0;
}

static int32_t mj_reset(void *ctx, uint8_t file) {
    mem_journal *s = (mem_journal *)ctx;
    if (file > 1) return -1;
    s->len[file] = 0;
    return 0;
}

static void test_abi_checks(void) {
    mk_platform p = platform(NULL);
    mk_core *c = NULL;
    CHECK(mk_abi_version() == ((MK_ABI_MAJOR << 16) | MK_ABI_MINOR));
    CHECK(MK_ABI_MINOR == 11);
    CHECK(MK_EV_EARLIER_ON_DEPOT == 14);
    CHECK(mk_init(MK_ABI_MAJOR + 1, 0, &p, &c) == MK_ERR_ABI);
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR + 1, &p, &c) == MK_ERR_ABI);
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, NULL, &c) == MK_ERR_ARG);
    /* Past four member channels is refused. */
    mk_platform five = platform(NULL);
    five.max_member_channels = 5;
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &five, &c) == MK_ERR_ARG);
    /* An ABI 0.8-sized struct has no member role, even if the field is set. */
    mk_platform old = platform(NULL);
    old.size = (uint32_t)offsetof(mk_platform, max_member_channels);
    old.max_member_channels = 2;
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &old, &c) == MK_OK);
    CHECK(mk_start(c, at(0)) == MK_OK);
    mk_status st;
    memset(&st, 0, sizeof st);
    st.size = sizeof st;
    CHECK(mk_status_read(c, &st) == MK_OK);
    CHECK(st.roles == 0);
    CHECK(st.command_version == MK_FORMAT);
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_OK);
    /* Called before mk_start. */
    CHECK(mk_tick(c, at(0)) == MK_ERR_STATE);
    CHECK(mk_rx(c, at(0), FIX_SEALED_GRP_DATA, 4, 0, 0) == MK_ERR_STATE);
}

/* A depot: provision, feed a sealed GRP_DATA, tick past HOLD, take the
 * announcement. */
static void test_depot(void) {
    mk_storage_ops ops;
    memset(&ops, 0, sizeof ops);
    ops.block_size = 4096;
    ops.block_count = 64;
    ops.prog_size = 4;
    mk_platform p = platform(&ops);
    mk_core *c = NULL;
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_OK);
    CHECK(mk_configure(c, at(0), MK_CFG_DEPOT_CHANNEL, FIX_DEPOT_PROVISIONING,
                       sizeof FIX_DEPOT_PROVISIONING) == MK_OK);
    CHECK(mk_start(c, at(0)) == MK_OK);
    CHECK(drain(c, 0, NULL) == 1); /* the channel's first epoch */

    CHECK(mk_rx(c, at(1000), FIX_SEALED_GRP_DATA, sizeof FIX_SEALED_GRP_DATA,
                20, -90) == MK_RX_TAKEN);
    mk_status st;
    memset(&st, 0, sizeof st);
    st.size = sizeof st;
    CHECK(mk_status_read(c, &st) == MK_OK);
    CHECK(st.roles == 2 && st.held_packets == 1 && st.rx_taken == 1);
    CHECK(st.heap_used > 0 && st.heap_peak >= st.heap_used);

    uint8_t buf[MK_TX_MAX], cls;
    size_t len;
    /* Before HOLD (20 s after the arrival) nothing is due. */
    CHECK(mk_tick(c, at(10000)) == MK_OK);
    CHECK(mk_poll_tx(c, at(10000), buf, sizeof buf, &len, &cls) == 0);

    /* Step the fake clock to each deadline until the announcement. */
    uint64_t now = 10000;
    int got = 0;
    while (!got && now < 120000) {
        uint64_t d = mk_next_deadline(c);
        CHECK(d != MK_NO_DEADLINE);
        if (d > now) now = d;
        CHECK(mk_tick(c, at(now)) == MK_OK);
        drain(c, now, NULL);
        got = mk_poll_tx(c, at(now), buf, sizeof buf, &len, &cls);
        CHECK(got >= 0);
        now++;
    }
    CHECK(got == 1);
    CHECK(now >= 21000);
    CHECK(cls == MK_TX_ANNOUNCE);
    CHECK(len > 3 && ((buf[0] >> 2) & 0x0f) == 0x0f); /* PT_RAW_CUSTOM */

    /* A buffer that is too small leaves a waiting packet queued. */
    int32_t r = mk_poll_tx(c, at(now), buf, 1, &len, &cls);
    CHECK(r == MK_ERR_BUFFER || r == 0);
    if (r == MK_ERR_BUFFER) {
        CHECK(len > 1 && len <= MK_TX_MAX); /* the size needed */
        CHECK(mk_poll_tx(c, at(now), buf, len, &len, &cls) == 1);
    }

    /* A packet of another channel is not taken. */
    uint8_t foreign[sizeof FIX_SEALED_GRP_DATA];
    memcpy(foreign, FIX_SEALED_GRP_DATA, sizeof foreign);
    foreign[3] ^= 0xff; /* the channel hash byte follows the one path hash */
    CHECK(mk_rx(c, at(now), foreign, sizeof foreign, 0, 0) == MK_RX_IGNORED);

    /* The depot channel as read back: hash, depot ID (bytes 1 to 4 of the
     * record), a held packet, no area paths, and the digest of a lone zero
     * count byte (SHA-256 starts 6e340b9c). */
    mk_depot_channel ch;
    memset(&ch, 0, sizeof ch);
    CHECK(mk_depot_channel_read(c, 0, &ch) == 1);
    CHECK(ch.channel_hash == FIX_DEPOT_PROVISIONING[0]);
    CHECK(memcmp(ch.depot_id, FIX_DEPOT_PROVISIONING + 1, 4) == 0);
    CHECK(ch.held_packets == 1 && ch.area_path_count == 0);
    CHECK(ch.store_epoch != 0);
    static const uint8_t digest0[4] = {0x6e, 0x34, 0x0b, 0x9c};
    CHECK(memcmp(ch.area_paths_digest, digest0, 4) == 0);
    CHECK(mk_depot_channel_read(c, 1, &ch) == 0);

    /* Sending the record again changes nothing. */
    CHECK(mk_configure(c, at(now), MK_CFG_DEPOT_CHANNEL, FIX_DEPOT_PROVISIONING,
                       sizeof FIX_DEPOT_PROVISIONING) == MK_OK);
    mk_depot_channel again;
    CHECK(mk_depot_channel_read(c, 0, &again) == 1);
    CHECK(again.store_epoch == ch.store_epoch);

    /* The announcements: channels (1), k (1), then k entries of 7 bytes. */
    uint8_t ann[64];
    size_t alen = 0;
    CHECK(mk_depot_announcements_read(c, 0, ann, sizeof ann, &alen) == MK_OK);
    CHECK(alen >= 2 && ann[0] == 1 && ann[1] >= 1);
    CHECK(alen == 2u + 7u * ann[1]);
    /* Newest first: new prefixes along the arrival path (0xFF), then zero-hop,
     * one prefix each. */
    CHECK(ann[1] == 2);
    CHECK(ann[6] == 1 && ann[7] == 0xFF && ann[8] == 1);
    CHECK(ann[13] == 1 && ann[14] == 0 && ann[15] == 1);
    CHECK(mk_depot_announcements_read(c, 0, ann, 1, &alen) == MK_ERR_BUFFER);
    CHECK(alen >= 2);
    CHECK(mk_depot_announcements_read(c, 5, ann, sizeof ann, &alen) == MK_OK);
    CHECK(alen == 1 && ann[0] == 1);

    memset(&st, 0, sizeof st);
    st.size = sizeof st;
    CHECK(mk_status_read(c, &st) == MK_OK);
    CHECK(st.store_bytes == 64u * 4096u && st.store_used > 0);
    CHECK(st.running_s > 0);

    /* Remove by depot ID: the channel goes, and removing it again is fine. */
    CHECK(mk_configure(c, at(now), MK_CFG_DEPOT_REMOVE, FIX_DEPOT_PROVISIONING + 1, 4) == MK_OK);
    CHECK(mk_depot_channel_read(c, 0, &ch) == 0);
    CHECK(mk_configure(c, at(now), MK_CFG_DEPOT_REMOVE, FIX_DEPOT_PROVISIONING + 1, 4) == MK_OK);
    CHECK(mk_configure(c, at(now), MK_CFG_DEPOT_REMOVE, FIX_DEPOT_PROVISIONING + 1, 3) == MK_ERR_INPUT);
}

/* A companion: submit a text and take the flood to transmit. */
static void test_member(void) {
    mk_platform p = platform(NULL);
    mk_core *c = NULL;
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_OK);
    CHECK(mk_configure(c, at(0), MK_CFG_INVITE, (const uint8_t *)FIX_INVITE,
                       strlen(FIX_INVITE)) == MK_OK);
    CHECK(mk_start(c, at(0)) == MK_OK);
    drain(c, 0, NULL);

    const char *text = "hello";
    uint8_t cmd[2 + 5] = { MK_FORMAT, MK_CMD_SEND };
    memcpy(cmd + 2, text, 5);
    CHECK(mk_command(c, at(1000), cmd, sizeof cmd) == MK_OK);

    uint8_t buf[MK_TX_MAX], cls;
    size_t len;
    /* The message is recorded before it goes out. */
    CHECK(mk_poll_tx(c, at(1000), buf, sizeof buf, &len, &cls) == 0);
    int events = 0;
    CHECK(drain(c, 1000, &events) >= 1);
    CHECK(events >= 1);

    CHECK(mk_poll_tx(c, at(1000), buf, 4, &len, &cls) == MK_ERR_BUFFER);
    CHECK(mk_poll_tx(c, at(1000), buf, sizeof buf, &len, &cls) == 1);
    CHECK(cls == MK_TX_MEMBER);
    CHECK(len > 3 && ((buf[0] >> 2) & 0x0f) == 0x06); /* PT_GRP_DATA */
    CHECK((buf[0] & 0x03) == 0x01);                   /* flood */

    uint32_t handle = 0;
    CHECK(mk_last_tx_handle(c, &handle) == 1);
    uint8_t sent[6] = { MK_FORMAT, MK_CMD_TRANSMITTED };
    memcpy(sent + 2, &handle, 4); /* little-endian hosts only, as the firmware */
    CHECK(mk_command(c, at(1100), sent, sizeof sent) == MK_OK);
    drain(c, 1100, NULL);

    mk_status st;
    memset(&st, 0, sizeof st);
    st.size = sizeof st;
    CHECK(mk_status_read(c, &st) == MK_OK);
    CHECK(st.roles == 1 && st.outbox_messages == 1);
    CHECK((st.capabilities & MK_CAP_OUTBOX) != 0);

    /* A bad invite is an input error, not a crash. */
    CHECK(mk_configure(c, at(0), MK_CFG_INVITE, (const uint8_t *)"nope", 4) ==
          MK_ERR_INPUT);
}

/* Two member channels: two invites, format 2 events carrying the channel hash. */
static void test_two_member_channels(void) {
    static const char invite2[] =
        "MESHKEEP:AEAQACAIBAEAQCAIBAEAQCAIBAEAQCAAAAAAB777777QCEJCGNCAABCUMVZXI";
    mk_platform p = platform(NULL);
    p.max_member_channels = 2;
    mk_core *c = NULL;
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_OK);
    CHECK(mk_configure(c, at(0), MK_CFG_INVITE, (const uint8_t *)FIX_INVITE,
                       strlen(FIX_INVITE)) == MK_OK);
    CHECK(mk_configure(c, at(0), MK_CFG_INVITE, (const uint8_t *)invite2,
                       strlen(invite2)) == MK_OK);
    CHECK(mk_start(c, at(0)) == MK_OK);

    uint8_t kind, key[MK_KEY_LEN], buf[MK_RECORD_MAX];
    size_t len;
    for (;;) {
        int32_t r = mk_poll_output(c, &kind, key, buf, sizeof buf, &len);
        CHECK(r >= 0);
        if (r == 0) break;
        if (kind == MK_OUT_PERSIST) {
            CHECK(mk_persist_done(c, at(0), true) == MK_OK);
        } else {
            CHECK(kind == MK_OUT_EVENT);
            CHECK(len >= 3 && buf[0] == MK_FORMAT_2);
        }
    }

    /* send text "hello" on channel hash 0xd7 (secret [7; 16]) */
    uint8_t cmd[2 + 1 + 12 + 5] = { MK_FORMAT_2, MK_CMD_SEND, 0xd7 };
    memcpy(cmd + 15, "hello", 5);
    CHECK(mk_command(c, at(1000), cmd, sizeof cmd) == MK_OK);
    int queued = 0, state = 0;
    for (;;) {
        int32_t r = mk_poll_output(c, &kind, key, buf, sizeof buf, &len);
        CHECK(r >= 0);
        if (r == 0) break;
        if (kind == MK_OUT_PERSIST) {
            CHECK(mk_persist_done(c, at(1000), true) == MK_OK);
        } else {
            CHECK(kind == MK_OUT_EVENT);
            CHECK(len >= 3 && buf[0] == MK_FORMAT_2);
            CHECK(buf[2] == 0xd7);
            if (buf[1] == MK_EV_QUEUED) queued++;
            if (buf[1] == MK_EV_STATE) state++;
        }
    }
    CHECK(queued == 1 && state >= 1);
    mk_status st;
    memset(&st, 0, sizeof st);
    st.size = sizeof st;
    CHECK(mk_status_read(c, &st) == MK_OK);
    CHECK(st.roles == 1 && st.outbox_messages == 1);
    CHECK(st.command_version == MK_FORMAT_2);
}

/* Answers every persist and keeps the epoch from a depot channel's record. */
static void drain_keep_epoch(mk_core *c, uint8_t epoch[2]) {
    uint8_t kind, key[MK_KEY_LEN], buf[MK_RECORD_MAX];
    size_t len;
    for (;;) {
        int32_t r = mk_poll_output(c, &kind, key, buf, sizeof buf, &len);
        CHECK(r >= 0);
        if (r == 0) break;
        if (kind != MK_OUT_PERSIST) continue;
        if (key[0] == 4 && len >= 4) memcpy(epoch, buf + 2, 2);
        CHECK(mk_persist_done(c, at(0), true) == MK_OK);
    }
}

/* Sends one frame and returns the reply's length once every write is
 * answered. */
static size_t ask(mk_core *c, uint8_t client, uint8_t transport,
                  const uint8_t *frame, size_t len, uint8_t *reply,
                  uint8_t epoch[2]) {
    CHECK(mk_proto_rx(c, at(0), transport, client, frame, len) == 1);
    drain_keep_epoch(c, epoch);
    uint8_t via = 0xff, who = 0xff, flags = 0xff;
    size_t got = 0;
    CHECK(mk_proto_poll(c, at(0), &via, &who, reply, MK_PROTO_FRAME_MAX, &got, &flags) == 1);
    CHECK(via == transport && who == client && flags == 0);
    return got;
}

/* The claim-and-add sequence of wire format section 8, byte for byte, then
 * a reset. */
static void test_proto(void) {
    mk_storage_ops ops;
    memset(&ops, 0, sizeof ops);
    ops.block_size = 4096;
    ops.block_count = 40;
    ops.prog_size = 4;
    mk_platform p = platform(&ops);
    p.features = MK_FEATURE_ESPNOW;
    mk_core *c = NULL;
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_OK);
    CHECK(mk_start(c, at(0)) == MK_OK);
    const uint8_t ser = MK_TRANSPORT_SERIAL;
    uint8_t r[MK_PROTO_FRAME_MAX], f[MK_PROTO_FRAME_MAX], epoch[2] = {0, 0};
    size_t n;

    /* The stock handshake is not Meshkeep. */
    static const uint8_t query[2] = {22, 3};
    CHECK(mk_proto_rx(c, at(0), ser, 1, query, 2) == 0);

    /* HELLO: magic, protocol 1, ABI, core version (skipped), capabilities
     * depot, command and event version 0x81, max transfer 1024, roles depot,
     * no faults, clock 1 (the last unix_s was not 0), empty journal. */
    static const uint8_t hello[8] = {0xD0, 0x01, 0x10, 'M', 'K', 1, 0x81, 173};
    n = ask(c, 1, ser, hello, sizeof hello, r, epoch);
    CHECK(n == 44);
    static const uint8_t hello_head[11] = {0x50, 0x01, 0x10, 0, 'M', 'K', 1,
                                           MK_ABI_MINOR, 0, MK_ABI_MAJOR, 0};
    static const uint8_t hello_tail[27] = {4, 0, 0, 0, 0, 0, 0, 0, 0x81, 0x81,
                                           0x00, 0x04, 0x02, 0, 1};
    CHECK(memcmp(r, hello_head, 11) == 0);
    CHECK(memcmp(r + 17, hello_tail, 27) == 0);

    /* DEPOT_INFO: no password, locked, serial, 0 of 9 channels. */
    static const uint8_t info[3] = {0xD0, 0x07, 0x11};
    n = ask(c, 1, ser, info, sizeof info, r, epoch);
    static const uint8_t info_want[25] = {0x50, 0x07, 0x11, 0, 0, 0, 0, 0, 9,
                                          0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                          0, 0, 0, 1, 1};
    CHECK(n == 25 && memcmp(r, info_want, 25) == 0);

    /* SET_PASSWORD, one part. */
    uint8_t setpw[5 + sizeof FIX_PASSWORD] = {0xD0, 0x09, 0x12, 0, 1};
    memcpy(setpw + 5, FIX_PASSWORD, sizeof FIX_PASSWORD);
    n = ask(c, 1, ser, setpw, sizeof setpw, r, epoch);
    static const uint8_t ok12[4] = {0x50, 0x09, 0x12, 0};
    CHECK(n == 4 && memcmp(r, ok12, 4) == 0);

    /* CONFIGURE 0/2: kind 1 and 167 record bytes; 1/2: the other 18. */
    CHECK(sizeof FIX_DEPOT_RECORD_PATHS == 185);
    uint8_t head0[6] = {0xD0, 0x04, 0x13, 0, 2, 1};
    memcpy(f, head0, 6);
    memcpy(f + 6, FIX_DEPOT_RECORD_PATHS, 167);
    n = ask(c, 1, ser, f, 173, r, epoch);
    static const uint8_t cont[5] = {0x50, 0x04, 0x13, 1, 0};
    CHECK(n == 5 && memcmp(r, cont, 5) == 0);
    uint8_t head1[5] = {0xD0, 0x04, 0x13, 1, 2};
    memcpy(f, head1, 5);
    memcpy(f + 5, FIX_DEPOT_RECORD_PATHS + 167, 18);
    n = ask(c, 1, ser, f, 23, r, epoch);
    static const uint8_t ok13[4] = {0x50, 0x04, 0x13, 0};
    CHECK(n == 4 && memcmp(r, ok13, 4) == 0);
    CHECK(epoch[0] != 0 || epoch[1] != 0);

    /* DEPOT_CHANNEL 0: 1, hash, D, epoch E, 0 held, 0 oldest, 3 paths,
     * digest. */
    static const uint8_t chan[4] = {0xD0, 0x0A, 0x14, 0};
    n = ask(c, 1, ser, chan, sizeof chan, r, epoch);
    uint8_t want[25] = {0x50, 0x0A, 0x14, 0, 1};
    want[5] = FIX_DEPOT_RECORD_PATHS[0];
    memcpy(want + 6, FIX_DEPOT_RECORD_PATHS + 1, 4);
    memcpy(want + 10, epoch, 2);
    want[20] = 3;
    memcpy(want + 21, FIX_PATHS_DIGEST, 4);
    CHECK(n == 25 && memcmp(r, want, 25) == 0);

    /* HELLO drops the unlock. */
    n = ask(c, 1, ser, hello, sizeof hello, r, epoch);
    CHECK(r[3] == 0);
    static const uint8_t chan2[4] = {0xD0, 0x0A, 0x16, 0};
    n = ask(c, 1, ser, chan2, sizeof chan2, r, epoch);
    CHECK(n == 4 && r[3] == 7); /* LOCKED */

    /* DEPOT_RESET: not over BLE; over serial with the wipe flag. */
    static const uint8_t wipe[7] = {0xD0, 0x0B, 0x30, 'W', 'I', 'P', 'E'};
    n = ask(c, 2, MK_TRANSPORT_BLE, hello, sizeof hello, r, epoch);
    n = ask(c, 2, MK_TRANSPORT_BLE, wipe, sizeof wipe, r, epoch);
    CHECK(n == 4 && r[3] == 9); /* NOT_ALLOWED */
    CHECK(mk_proto_rx(c, at(0), ser, 1, wipe, sizeof wipe) == 1);
    uint8_t via = 0xff, who = 0, flags = 0;
    CHECK(mk_proto_poll(c, at(0), &via, &who, r, sizeof r, &n, &flags) == 1);
    CHECK(via == ser && who == 1 && flags == MK_PROTO_WIPE && n == 4 && r[3] == 0);

    uint8_t on = 9, ch = 9;
    CHECK(mk_depot_settings_read(c, &on, &ch) == MK_OK);
    CHECK(on == 1 && ch == 1);
    CHECK(mk_proto_session_end(c, ser, 1) == MK_OK);
    CHECK(mk_proto_session_end(c, 4, 1) == MK_ERR_ARG);
}

/* A block device in memory: a program only clears bits, and only synced
 * data survives a power cut. */
#define DEV_BLOCKS 16u
#define DEV_BLOCK 4096u
typedef struct {
    uint8_t cur[DEV_BLOCKS * DEV_BLOCK];
    uint8_t dur[DEV_BLOCKS * DEV_BLOCK];
    unsigned syncs;
} fake_dev;

static int32_t dev_read(void *ctx, uint32_t b, uint32_t off, uint8_t *buf, size_t len) {
    fake_dev *d = ctx;
    if (b >= DEV_BLOCKS || off + len > DEV_BLOCK) return -1;
    memcpy(buf, d->cur + b * DEV_BLOCK + off, len);
    return 0;
}

static int32_t dev_prog(void *ctx, uint32_t b, uint32_t off, const uint8_t *buf, size_t len) {
    fake_dev *d = ctx;
    if (b >= DEV_BLOCKS || off + len > DEV_BLOCK) return -1;
    for (size_t i = 0; i < len; i++) d->cur[b * DEV_BLOCK + off + i] &= buf[i];
    return 0;
}

static int32_t dev_erase(void *ctx, uint32_t b) {
    fake_dev *d = ctx;
    if (b >= DEV_BLOCKS) return -1;
    memset(d->cur + b * DEV_BLOCK, 0xff, DEV_BLOCK);
    return 0;
}

static int32_t dev_erase_noop(void *ctx, uint32_t b) {
    (void)ctx;
    return b < DEV_BLOCKS ? 0 : -1;
}

static int32_t dev_sync(void *ctx) {
    fake_dev *d = ctx;
    memcpy(d->dur, d->cur, sizeof d->cur);
    d->syncs++;
    return 0;
}

static int32_t dev_blank(void *ctx, uint32_t b, uint32_t off, uint32_t len) {
    (void)ctx; (void)b; (void)off; (void)len;
    return 1; /* a card or file: always */
}

static mk_storage_ops dev_ops(fake_dev *d) {
    mk_storage_ops ops;
    memset(&ops, 0, sizeof ops);
    ops.ctx = d;
    ops.block_size = DEV_BLOCK;
    ops.block_count = DEV_BLOCKS;
    ops.prog_size = 4;
    ops.read = dev_read;
    ops.prog = dev_prog;
    ops.erase = dev_erase;
    ops.sync = dev_sync;
    return ops;
}

/* Answers persists, keeping the last depot record for the next boot. */
static void keep(mk_core *c, uint8_t key[MK_KEY_LEN], uint8_t *rec, size_t *rec_len) {
    uint8_t kind, k[MK_KEY_LEN], buf[MK_RECORD_MAX];
    size_t len;
    while (mk_poll_output(c, &kind, k, buf, sizeof buf, &len) == 1) {
        if (kind != MK_OUT_PERSIST) continue;
        memcpy(key, k, MK_KEY_LEN);
        memcpy(rec, buf, len);
        *rec_len = len;
        CHECK(mk_persist_done(c, at(0), true) == MK_OK);
    }
}

/* A depot on a block device starts within 32 KB of heap, keeps its packets
 * on the device, and finds them and its epoch after a power cut. */
/* A member with the journal on a C memory store: join, READ_EVENTS and one
 * EVENT push reassembled through the static library. */
static int drain_any_format(mk_core *c, uint64_t ms, int *events) {
    uint8_t kind, key[MK_KEY_LEN], buf[MK_RECORD_MAX];
    size_t len;
    int persists = 0;
    for (;;) {
        int32_t r = mk_poll_output(c, &kind, key, buf, sizeof buf, &len);
        CHECK(r >= 0);
        if (r == 0) break;
        if (kind == MK_OUT_PERSIST) {
            persists++;
            CHECK(mk_persist_done(c, at(ms), true) == MK_OK);
        } else {
            CHECK(kind == MK_OUT_EVENT);
            CHECK(len >= 2 && (buf[0] == MK_FORMAT || buf[0] == MK_FORMAT_2));
            if (events) (*events)++;
        }
    }
    return persists;
}

static void test_journal_events(void) {
    mem_journal store;
    memset(&store, 0, sizeof store);
    mk_journal_ops jops;
    memset(&jops, 0, sizeof jops);
    jops.ctx = &store;
    jops.size_bytes = (uint32_t)(2 * MJ_FILE_CAP);
    jops.len = mj_len;
    jops.read = mj_read;
    jops.append = mj_append;
    jops.reset = mj_reset;

    mk_platform p = platform(NULL);
    p.max_member_channels = 1;
    p.journal = &jops;
    mk_core *c = NULL;
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_OK);
    CHECK(mk_start(c, at(0)) == MK_OK);
    drain_any_format(c, 0, NULL);
    CHECK(mk_configure(c, at(0), MK_CFG_INVITE, (const uint8_t *)FIX_INVITE,
                       strlen(FIX_INVITE)) == MK_OK);
    int events = 0;
    CHECK(drain_any_format(c, 0, &events) >= 1);
    CHECK(events >= 1);

    uint8_t r[MK_PROTO_FRAME_MAX], epoch[2] = {0, 0};
    static const uint8_t hello[8] = {0xD0, 0x01, 0x20, 'M', 'K', 1, MK_FORMAT_2, 173};
    size_t n = ask(c, 1, MK_TRANSPORT_SERIAL, hello, sizeof hello, r, epoch);
    CHECK(n == 44 && r[3] == 0);
    uint32_t id = (uint32_t)r[32] | ((uint32_t)r[33] << 8) | ((uint32_t)r[34] << 16) |
                  ((uint32_t)r[35] << 24);
    uint32_t first = (uint32_t)r[36] | ((uint32_t)r[37] << 8) | ((uint32_t)r[38] << 16) |
                     ((uint32_t)r[39] << 24);
    uint32_t next = (uint32_t)r[40] | ((uint32_t)r[41] << 8) | ((uint32_t)r[42] << 16) |
                    ((uint32_t)r[43] << 24);
    CHECK(first == 0 && next == (uint32_t)events);

    uint8_t read_ev[11] = {0xD0, 0x06, 0x21, 0, 0, 0, 0, 0, 0, 0, 0};
    read_ev[3] = (uint8_t)id;
    read_ev[4] = (uint8_t)(id >> 8);
    read_ev[5] = (uint8_t)(id >> 16);
    read_ev[6] = (uint8_t)(id >> 24);
    n = ask(c, 1, MK_TRANSPORT_SERIAL, read_ev, sizeof read_ev, r, epoch);
    CHECK(n == 12 && r[3] == 0);
    uint32_t got_first = (uint32_t)r[4] | ((uint32_t)r[5] << 8) | ((uint32_t)r[6] << 16) |
                         ((uint32_t)r[7] << 24);
    uint32_t got_next = (uint32_t)r[8] | ((uint32_t)r[9] << 8) | ((uint32_t)r[10] << 16) |
                        ((uint32_t)r[11] << 24);
    CHECK(got_first == first && got_next == next);

    int pushed = 0;
    uint32_t cur_seq = 0;
    int in_event = 0;
    uint8_t next_part = 0, parts = 0;
    uint8_t ev[MK_RECORD_MAX];
    size_t ev_len = 0;
    for (;;) {
        uint8_t via = 0xff, who = 0xff, flags = 0xff;
        size_t got = 0;
        int32_t pr = mk_proto_poll(c, at(0), &via, &who, r, MK_PROTO_FRAME_MAX, &got, &flags);
        CHECK(pr >= 0);
        if (pr == 0) break;
        CHECK(via == MK_TRANSPORT_SERIAL && who == 1 && flags == 0);
        CHECK(got >= 8 && r[0] == 0xD0 && r[1] == 0x01);
        uint32_t seq = (uint32_t)r[2] | ((uint32_t)r[3] << 8) | ((uint32_t)r[4] << 16) |
                       ((uint32_t)r[5] << 24);
        uint8_t part = r[6], nparts = r[7];
        if (!in_event) {
            CHECK(part == 0 && nparts >= 1 && seq == cur_seq);
            parts = nparts;
            next_part = 0;
            ev_len = 0;
            in_event = 1;
        } else {
            CHECK(seq == cur_seq && nparts == parts);
        }
        CHECK(part == next_part);
        CHECK(got - 8 <= 165);
        CHECK(ev_len + (got - 8) <= sizeof ev);
        memcpy(ev + ev_len, r + 8, got - 8);
        ev_len += got - 8;
        next_part++;
        if (next_part == parts) {
            CHECK(ev_len >= 2 && ev[0] == MK_FORMAT_2);
            CHECK(ev[1] == MK_EV_CHANNEL);
            pushed++;
            cur_seq++;
            in_event = 0;
        }
    }
    CHECK(!in_event);
    CHECK(pushed == events);
}

/* The journal on raw NOR flash, on a C memory device: blocks 1 and 2 of 4
 * hold it, the rest stay blank, and a restart over the same bytes keeps the
 * journal ID. Also refused together with the two-file journal. */
#define MN_BLOCK 4096u
#define MN_BLOCKS 4u

typedef struct {
    uint8_t bytes[MN_BLOCKS * MN_BLOCK];
    unsigned syncs;
    int pending;
} mem_nor;

static int32_t mn_read(void *ctx, uint32_t b, uint32_t off, uint8_t *buf, size_t len) {
    mem_nor *s = (mem_nor *)ctx;
    if (b >= MN_BLOCKS || off > MN_BLOCK || len > MN_BLOCK - off) return -1;
    memcpy(buf, s->bytes + (size_t)b * MN_BLOCK + off, len);
    return 0;
}

static int32_t mn_prog(void *ctx, uint32_t b, uint32_t off, const uint8_t *data, size_t len) {
    mem_nor *s = (mem_nor *)ctx;
    if (b >= MN_BLOCKS || off > MN_BLOCK || len > MN_BLOCK - off) return -1;
    for (size_t i = 0; i < len; i++) s->bytes[(size_t)b * MN_BLOCK + off + i] &= data[i];
    return 0;
}

static int32_t mn_erase(void *ctx, uint32_t b) {
    mem_nor *s = (mem_nor *)ctx;
    if (b >= MN_BLOCKS) return -1;
    memset(s->bytes + (size_t)b * MN_BLOCK, 0xff, MN_BLOCK);
    return 0;
}

static int32_t mn_sync(void *ctx) {
    ((mem_nor *)ctx)->syncs++;
    return 0;
}

static int32_t mn_pending(void *ctx) {
    return ((mem_nor *)ctx)->pending;
}

static int32_t mn_set_pending(void *ctx, uint8_t on) {
    ((mem_nor *)ctx)->pending = on;
    return 0;
}

static void nor_hello(mk_core *c, uint32_t *id, uint32_t *first, uint32_t *next) {
    uint8_t r[MK_PROTO_FRAME_MAX], epoch[2] = {0, 0};
    static const uint8_t hello[8] = {0xD0, 0x01, 0x20, 'M', 'K', 1, MK_FORMAT_2, 173};
    size_t n = ask(c, 1, MK_TRANSPORT_SERIAL, hello, sizeof hello, r, epoch);
    CHECK(n == 44 && r[3] == 0);
    *id = (uint32_t)r[32] | ((uint32_t)r[33] << 8) | ((uint32_t)r[34] << 16) |
          ((uint32_t)r[35] << 24);
    *first = (uint32_t)r[36] | ((uint32_t)r[37] << 8) | ((uint32_t)r[38] << 16) |
             ((uint32_t)r[39] << 24);
    *next = (uint32_t)r[40] | ((uint32_t)r[41] << 8) | ((uint32_t)r[42] << 16) |
            ((uint32_t)r[43] << 24);
}

static void test_journal_nor(void) {
    static mem_nor nor;
    memset(nor.bytes, 0xff, sizeof nor.bytes);
    nor.syncs = 0;
    mk_journal_nor_ops jops;
    memset(&jops, 0, sizeof jops);
    jops.ctx = &nor;
    jops.block_size = MN_BLOCK;
    jops.prog_size = 1;
    jops.first_block = 1;
    jops.blocks = 2;
    jops.read = mn_read;
    jops.prog = mn_prog;
    jops.erase = mn_erase;
    jops.sync = mn_sync;

    mk_platform p = platform(NULL);
    p.max_member_channels = 1;
    p.journal_nor = &jops;
    mk_core *c = NULL;
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_OK);
    CHECK(mk_start(c, at(0)) == MK_OK);
    drain_any_format(c, 0, NULL);
    CHECK(mk_configure(c, at(0), MK_CFG_INVITE, (const uint8_t *)FIX_INVITE,
                       strlen(FIX_INVITE)) == MK_OK);
    int events = 0;
    drain_any_format(c, 0, &events);
    CHECK(events >= 1);
    CHECK(nor.syncs >= 1);
    uint32_t id = 0, first = 0, next = 0;
    nor_hello(c, &id, &first, &next);
    CHECK(first == 0 && next == (uint32_t)events);
    for (uint32_t b = 0; b < MN_BLOCKS; b++) {
        int blank = 1;
        for (uint32_t i = 0; i < MN_BLOCK; i++) blank &= nor.bytes[b * MN_BLOCK + i] == 0xff;
        if (b == 0 || b == 3) CHECK(blank);
        if (b == 1) CHECK(!blank);
    }

    /* The same bytes after a restart: the same journal. */
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_OK);
    CHECK(mk_start(c, at(0)) == MK_OK);
    uint32_t id2 = 0, first2 = 1, next2 = 0;
    nor_hello(c, &id2, &first2, &next2);
    CHECK(id2 == id && first2 == 0 && next2 >= next);

    /* A reset gives a new journal: another ID, from sequence 0. */
    CHECK(mk_journal_nor_reset(MK_ABI_MAJOR, MK_ABI_MINOR, &p) == MK_OK);
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_OK);
    CHECK(mk_start(c, at(0)) == MK_OK);
    uint32_t id3 = id, first3 = 1, next3 = 1;
    nor_hello(c, &id3, &first3, &next3);
    CHECK(id3 != id && first3 == 0);

    /* With the reset-pending flag: a reset leaves it clear, and a flag left
     * set (a reset cut short) is finished by mk_init, which starts another
     * journal. One of the two callbacks alone is refused. */
    jops.reset_pending = mn_pending;
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_ERR_ARG);
    jops.set_reset_pending = mn_set_pending;
    CHECK(mk_journal_nor_reset(MK_ABI_MAJOR, MK_ABI_MINOR, &p) == MK_OK);
    CHECK(nor.pending == 0);
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_OK);
    CHECK(mk_start(c, at(0)) == MK_OK);
    uint32_t id4 = 0, first4 = 1, next4 = 1;
    nor_hello(c, &id4, &first4, &next4);
    CHECK(id4 != id3 && first4 == 0);
    nor.pending = 1;
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_OK);
    CHECK(nor.pending == 0);
    CHECK(mk_start(c, at(0)) == MK_OK);
    uint32_t id5 = 0, first5 = 1, next5 = 1;
    nor_hello(c, &id5, &first5, &next5);
    CHECK(id5 != id4 && first5 == 0);
    jops.reset_pending = NULL;
    jops.set_reset_pending = NULL;

    /* One journal only. */
    mem_journal files;
    memset(&files, 0, sizeof files);
    mk_journal_ops fops;
    memset(&fops, 0, sizeof fops);
    fops.ctx = &files;
    fops.size_bytes = (uint32_t)(2 * MJ_FILE_CAP);
    fops.len = mj_len;
    fops.read = mj_read;
    fops.append = mj_append;
    fops.reset = mj_reset;
    p.journal = &fops;
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_ERR_ARG);
}

static void test_block_depot(void) {
    static fake_dev dev;
    memset(dev.cur, 0xff, sizeof dev.cur);
    memset(dev.dur, 0xff, sizeof dev.dur);
    mk_storage_ops ops = dev_ops(&dev);
    mk_platform p = platform(&ops);
    p.heap_budget = 32u << 10;
    uint8_t key[MK_KEY_LEN], rec[MK_RECORD_MAX];
    size_t rec_len = 0;
    mk_core *c = NULL;
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_OK);
    CHECK(mk_configure(c, at(0), MK_CFG_DEPOT_CHANNEL, FIX_DEPOT_PROVISIONING,
                       sizeof FIX_DEPOT_PROVISIONING) == MK_OK);
    CHECK(mk_start(c, at(0)) == MK_OK);
    keep(c, key, rec, &rec_len);
    CHECK(rec_len > 0);
    CHECK(mk_rx(c, at(1000), FIX_SEALED_GRP_DATA, sizeof FIX_SEALED_GRP_DATA, 20, -90) ==
          MK_RX_TAKEN);
    mk_depot_channel before;
    memset(&before, 0, sizeof before);
    CHECK(mk_depot_channel_read(c, 0, &before) == 1);
    CHECK(before.held_packets == 1 && before.store_epoch != 0);
    CHECK(dev.syncs > 0);
    mk_status st;
    memset(&st, 0, sizeof st);
    st.size = sizeof st;
    CHECK(mk_status_read(c, &st) == MK_OK);
    CHECK(st.heap_budget == (32u << 10) && st.heap_peak <= st.heap_budget);
    CHECK(st.store_bytes == DEV_BLOCKS * DEV_BLOCK && st.store_used > 0);

    /* Power cut: only synced data is left. The host restores its records. */
    memcpy(dev.cur, dev.dur, sizeof dev.cur);
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_OK);
    CHECK(mk_restore(c, key, rec, rec_len) == MK_OK);
    CHECK(mk_configure(c, at(0), MK_CFG_DEPOT_CHANNEL, FIX_DEPOT_PROVISIONING,
                       sizeof FIX_DEPOT_PROVISIONING) == MK_OK);
    CHECK(mk_start(c, at(0)) == MK_OK);
    mk_depot_channel after;
    memset(&after, 0, sizeof after);
    CHECK(mk_depot_channel_read(c, 0, &after) == 1);
    CHECK(after.store_epoch == before.store_epoch);
    CHECK(after.held_packets == 1);
}

/* The same on a card: blank is a callback, erase does nothing. */
static void test_block_depot_blank_callback(void) {
    static fake_dev dev;
    memset(dev.cur, 0x5a, sizeof dev.cur);
    memset(dev.dur, 0x5a, sizeof dev.dur);
    mk_storage_ops ops = dev_ops(&dev);
    ops.blank = dev_blank;
    ops.erase = dev_erase_noop;
    mk_platform p = platform(&ops);
    mk_core *c = NULL;
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_OK);
    CHECK(mk_configure(c, at(0), MK_CFG_DEPOT_CHANNEL, FIX_DEPOT_PROVISIONING,
                       sizeof FIX_DEPOT_PROVISIONING) == MK_OK);
    CHECK(mk_start(c, at(0)) == MK_OK);
    drain(c, 0, NULL);
    CHECK(mk_rx(c, at(1000), FIX_SEALED_GRP_DATA, sizeof FIX_SEALED_GRP_DATA, 20, -90) ==
          MK_RX_TAKEN);
    mk_depot_channel ch;
    memset(&ch, 0, sizeof ch);
    CHECK(mk_depot_channel_read(c, 0, &ch) == 1 && ch.held_packets == 1);
}

/* What the keyed ceiling copies were asked. */
typedef struct {
    unsigned time_reads;
    unsigned saves;
    uint32_t last_time;
} ceil_log;

static uint32_t ceil_time(void *ctx) {
    ((ceil_log *)ctx)->time_reads++;
    return 0;
}

static uint32_t ceil_send(void *ctx, uint8_t slot, uint16_t epoch) {
    (void)ctx; (void)slot; (void)epoch;
    return 0;
}

static int32_t ceil_save(void *ctx, uint32_t t, uint8_t has_send, uint8_t slot, uint16_t epoch,
                         uint32_t send) {
    (void)has_send; (void)slot; (void)epoch; (void)send;
    ceil_log *l = ctx;
    l->saves++;
    l->last_time = t;
    return 0;
}

/* A card depot reads the saved ceilings at open and saves each raise to the
 * platform's copies; a partial set of callbacks is refused at init. */
static void test_card_depot_ceiling_callbacks(void) {
    static fake_dev dev;
    memset(dev.cur, 0x5a, sizeof dev.cur);
    memset(dev.dur, 0x5a, sizeof dev.dur);
    mk_storage_ops ops = dev_ops(&dev);
    ops.blank = dev_blank;
    ops.erase = dev_erase_noop;
    ceil_log log;
    memset(&log, 0, sizeof log);
    mk_ceiling_ops ceil;
    memset(&ceil, 0, sizeof ceil);
    ceil.ctx = &log;
    ceil.time = ceil_time;
    ceil.send = ceil_send;
    ceil.save = ceil_save;
    mk_platform p = platform(&ops);
    p.ceiling = &ceil;
    mk_core *c = NULL;
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_OK);
    CHECK(log.time_reads > 0);
    CHECK(mk_configure(c, at(0), MK_CFG_DEPOT_CHANNEL, FIX_DEPOT_PROVISIONING,
                       sizeof FIX_DEPOT_PROVISIONING) == MK_OK);
    CHECK(mk_start(c, at(0)) == MK_OK);
    drain(c, 0, NULL);
    CHECK(mk_rx(c, at(1000), FIX_SEALED_GRP_DATA, sizeof FIX_SEALED_GRP_DATA, 20, -90) ==
          MK_RX_TAKEN);
    CHECK(log.saves > 0);
    CHECK(log.last_time > 0);
    mk_depot_channel ch;
    memset(&ch, 0, sizeof ch);
    CHECK(mk_depot_channel_read(c, 0, &ch) == 1 && ch.held_packets == 1);

    ceil.save = NULL;
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_ERR_ARG);
}

/* A device with some callbacks missing, or a RAM log that cannot fit a
 * quarter of the budget, is refused at init. */
static void test_log_refused_at_init(void) {
    static fake_dev dev;
    mk_core *c = NULL;
    mk_storage_ops ops = dev_ops(&dev);
    ops.sync = NULL;
    mk_platform p = platform(&ops);
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_ERR_ARG);

    mk_storage_ops ram;
    memset(&ram, 0, sizeof ram);
    ram.block_size = 4096;
    ram.block_count = 64;
    ram.prog_size = 4;
    p = platform(&ram);
    p.heap_budget = 64u << 10; /* a quarter is 16 KB: under five blocks */
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_ERR_ARG);
    p.heap_budget = 128u << 10;
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, &p, &c) == MK_OK);
}

int main(void) {
    test_abi_checks();
    test_depot();
    test_member();
    test_two_member_channels();
    test_proto();
    test_journal_events();
    test_journal_nor();
    test_block_depot();
    test_block_depot_blank_callback();
    test_card_depot_ceiling_callbacks();
    test_log_refused_at_init();
    printf("ok\n");
    return 0;
}
