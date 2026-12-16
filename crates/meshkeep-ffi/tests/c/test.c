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

static void test_abi_checks(void) {
    mk_platform p = platform(NULL);
    mk_core *c = NULL;
    CHECK(mk_abi_version() == ((MK_ABI_MAJOR << 16) | MK_ABI_MINOR));
    CHECK(mk_init(MK_ABI_MAJOR + 1, 0, &p, &c) == MK_ERR_ABI);
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR + 1, &p, &c) == MK_ERR_ABI);
    CHECK(mk_init(MK_ABI_MAJOR, MK_ABI_MINOR, NULL, &c) == MK_ERR_ARG);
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

int main(void) {
    test_abi_checks();
    test_depot();
    test_member();
    printf("ok\n");
    return 0;
}
