//! Meshkeep core C ABI for firmware (meshkeep-spec `docs/core-interface.md`,
//! "Firmware: the C ABI"). A static library over the core; `include/meshkeep.h`
//! is generated from this file by cbindgen. Thin: no protocol decisions.
//!
//! All calls come from one thread. Callbacks must not call `mk_*`.

// `no_std` with the platform allocator and panic handler only when panics
// abort and this is not the unit-test build: the firmware profile, and the
// bare-metal targets, which abort by default. Host checks and tests on the
// default profile link std instead, since unwinding needs it.
#![cfg_attr(all(panic = "abort", not(test)), no_std)]
#![allow(non_camel_case_types)]
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

mod codec;
mod journal;
mod node;
mod proto;
mod refs;
mod rt;
mod store;

use core::ffi::{c_char, c_void};
use core::sync::atomic::{AtomicBool, Ordering};

use meshkeep_core::Now;
#[cfg(feature = "journal-nor")]
use meshkeep_core::proto::journal_nor::{NorJournal, ResetMarker, ResetNote};
use meshkeep_core::proto::{self as sp, JournalHandle, Server, Transport};

use journal::CJournal;
use node::Node;
use rt::{Hooks, PlatformRng, Racy, Slot};

/// ABI major version. While 0, the minor must match exactly.
pub const MK_ABI_MAJOR: u32 = 0;
/// ABI minor version.
pub const MK_ABI_MINOR: u32 = 11;

/// Largest raw packet from `mk_poll_tx`.
pub const MK_TX_MAX: usize = 256;
/// Record key length: class (1) plus id (16).
pub const MK_KEY_LEN: usize = 17;
/// Largest record value or encoded event.
pub const MK_RECORD_MAX: usize = 1024;
/// `mk_next_deadline` result when nothing is scheduled.
pub const MK_NO_DEADLINE: u64 = u64::MAX;

/// Success.
pub const MK_OK: i32 = 0;
/// Header and library versions differ.
pub const MK_ERR_ABI: i32 = -1;
/// Null pointer or impossible length.
pub const MK_ERR_ARG: i32 = -2;
/// The caller's buffer is too small; the item stays queued and `*len` is
/// set to the size needed.
pub const MK_ERR_BUFFER: i32 = -3;
/// Call out of order, such as `mk_rx` before `mk_start`, or a call made from
/// inside a platform callback.
pub const MK_ERR_STATE: i32 = -4;
/// Config, invite or command bytes invalid.
pub const MK_ERR_INPUT: i32 = -5;
/// Record or command from a newer version.
pub const MK_ERR_VERSION: i32 = -6;
/// The depot log failed.
pub const MK_ERR_STORAGE: i32 = -7;
/// A fixed capacity is reached, such as the outbox.
pub const MK_ERR_FULL: i32 = -8;

/// `mk_configure` kind: a depot channel as provisioned (wire format section 8).
pub const MK_CFG_DEPOT_CHANNEL: u8 = 1;
/// `mk_configure` kind: `MESHKEEP:` invite text.
pub const MK_CFG_INVITE: u8 = 2;
/// `mk_configure` kind: the member leaves a channel; one byte, the channel
/// hash. Drops the member, queues a delete (empty value) for every class 1
/// to 3, 8 and 9 record of that channel, and emits `ChannelRemoved`. An
/// unknown hash is `MK_OK`. Never touches depot channels: use
/// `MK_CFG_DEPOT_REMOVE`.
pub const MK_CFG_REMOVE_CHANNEL: u8 = 3;
/// `mk_configure` kind: remove a depot channel by depot ID; four bytes. `MK_OK`
/// also when the depot ID is not held.
pub const MK_CFG_DEPOT_REMOVE: u8 = 4;

/// `mk_poll_output` kind: write this record; answer with `mk_persist_done`.
pub const MK_OUT_PERSIST: u8 = 1;
/// `mk_poll_output` kind: an encoded event for the user interface.
pub const MK_OUT_EVENT: u8 = 2;

/// `mk_rx` result: not for this node.
pub const MK_RX_IGNORED: i32 = 0;
/// `mk_rx` result: a role took the packet: a channel packet of the member's
/// or a depot's channel, or a link packet that made a machine act.
pub const MK_RX_TAKEN: i32 = 1;

/// Transmit classes of a depot's packets.
pub const MK_TX_STATUS_OR_CHECK: u8 = 0;
pub const MK_TX_ANNOUNCE: u8 = 1;
pub const MK_TX_REPLAY: u8 = 2;
pub const MK_TX_PUSH_SYMBOL: u8 = 3;
/// Transmit class of the member's own packets (outbox and sync).
pub const MK_TX_MEMBER: u8 = 4;

/// Capability: the radio runs the outbox.
pub const MK_CAP_OUTBOX: u64 = 1;
/// Capability: the radio runs member sync with pinned depots.
pub const MK_CAP_MEMBER_SYNC: u64 = 2;
/// Capability: the radio runs the depot role.
pub const MK_CAP_DEPOT: u64 = 4;

/// Record class of a depot channel's epoch record; the id is the depot ID,
/// then zeros. Classes 1 to 3 are the member's.
pub(crate) const CLASS_DEPOT: u8 = 4;

/// Record classes of the companion sub-protocol server, added in ABI 0.3:
/// 5 the provisioning password, 6 the depot settings, 7 a depot channel
/// record as provisioned (id: the depot ID, then zeros). Give them back with
/// `mk_restore` like the others; `mk_start` provisions every depot channel
/// record it was given. A depot wipe deletes classes 4 to 7.
pub const MK_CLASS_PASSWORD: u8 = 5;
pub const MK_CLASS_SETTINGS: u8 = 6;
pub const MK_CLASS_DEPOT_RECORD: u8 = 7;

/// Record class of a member channel's invite: the id is zeros with the
/// channel hash in byte 15; the value is version 1 then the invite text.
/// Written after `mk_start` and restored before it. Leaving deletes it.
pub const MK_CLASS_INVITE: u8 = 8;

/// Record class of a member channel's client reference list: the id is zeros
/// with the channel hash in byte 15; the value is version 1, count, then
/// `ref, id` per entry, oldest first, at most 32. Restored before `mk_start`
/// and deleted with the channel.
pub const MK_CLASS_REFS: u8 = 9;

/// `mk_proto_rx` transport: USB or hardware serial.
pub const MK_TRANSPORT_SERIAL: u8 = 0;
/// `mk_proto_rx` transport: BLE, paired with upstream's passkey. A link
/// without that pairing is `MK_TRANSPORT_STATION`.
pub const MK_TRANSPORT_BLE: u8 = 1;
/// `mk_proto_rx` transport: the `/mk` WebSocket through the radio's own
/// access point.
pub const MK_TRANSPORT_OWN_AP: u8 = 2;
/// `mk_proto_rx` transport: the `/mk` WebSocket from a station network.
/// Not trusted: no password or key crosses it.
pub const MK_TRANSPORT_STATION: u8 = 3;

/// Largest companion frame, without the serial `<` or `>` and length.
pub const MK_PROTO_FRAME_MAX: usize = 173;
/// `mk_proto_poll` flag: DEPOT_RESET (wire format section 8). Before
/// sending the frame, durably record that a wipe is pending and delete every
/// record of classes 4 to 7. Send the frame, then erase the whole store
/// device, clear the pending mark and reboot. At start, finish a pending wipe
/// before `mk_init`, so a power cut during the erase still completes it. If
/// the mark cannot be recorded, erase first and send after. Take no further
/// output from the library in between.
pub const MK_PROTO_WIPE: u8 = 1;

/// `mk_platform.features` bit: the radio has ESP-NOW.
pub const MK_FEATURE_ESPNOW: u32 = 1;

// The header carries literals; they must be the server's values.
const _: () = assert!(
    MK_CLASS_PASSWORD == sp::CLASS_PASSWORD
        && MK_CLASS_SETTINGS == sp::CLASS_SETTINGS
        && MK_CLASS_DEPOT_RECORD == sp::CLASS_DEPOT_RECORD
        && MK_PROTO_FRAME_MAX == sp::F_MAX
        && MK_TRANSPORT_STATION == sp::Transport::Station as u8
);

/// The first format byte of the format 1 command and event encoding. It is
/// outside the range 1 to 0x7f that the core's future `postcard` encodings
/// will use as format versions, so the two cannot be confused. Any other
/// first byte is refused with `MK_ERR_VERSION`. Format 2 (`MK_FORMAT_2`) adds
/// a channel hash to every member command and event and a client reference
/// to `Send`, `Queued` and `Refused`. The core defines both in
/// `meshkeep_core::api`.
///
/// Commands and events are `format (1) || kind (1) || fields`, integers
/// little-endian. A message id is 18 bytes: sender prefix (4), sender epoch
/// (2), sequence (4), digest (8). Format 1 commands: send `text` (UTF-8 to
/// the end); discard and retry `id`; fetch older `depot (4)`; transmitted
/// `handle (4)`. Format 1 events: queued `id, sender_ts (4), text`; state
/// `id, state (1), arg (1)` (0 queued, 1 sent, 2 waiting, 3 checking, 4 held,
/// 5 stored with the depot count in arg, 6 retired with arg 1 if expired, 7
/// discarded); refused `reason (1)`; depot not storing and depot storing
/// `depot (4)`; heard `received (4), payload`; message `id, sender_ts (4),
/// source (1), has_rx (1), snr_x4 (1), rssi (1), text`; gap `sender prefix
/// (4), epoch (2), sequence (4)`; invite update `version (2), valid_until
/// (4), n (1), n depots (4 each)`; checked at `depot (4), unix (4)`; depot
/// state `channel hash (1), state (1)` (0 running, 1 full, 2 stuck). Readers
/// skip kinds they do not know.
pub const MK_FORMAT: u8 = 0x81;

/// The first format byte of the format 2 command and event encoding. A
/// format 2 member command and event carry the channel hash after the kind.
/// A node with `max_member_channels` 0 emits format 1 events; with the
/// member role it emits format 2 events.
pub const MK_FORMAT_2: u8 = 0x82;

const _: () = assert!(
    MK_FORMAT == meshkeep_core::api::FORMAT_1 && MK_FORMAT_2 == meshkeep_core::api::FORMAT_2
);

/// Command kind: send a text.
pub const MK_CMD_SEND: u8 = 1;
/// Command kind: discard a message that is not stored.
pub const MK_CMD_DISCARD: u8 = 2;
/// Command kind: try a held message again.
pub const MK_CMD_RETRY: u8 = 3;
/// Command kind: ask a depot for older history.
pub const MK_CMD_FETCH_OLDER: u8 = 4;
/// Command kind: an outbox packet went on air; the handle comes from
/// `mk_last_tx_handle`.
pub const MK_CMD_TRANSMITTED: u8 = 5;
/// Command kind, format 2 only: re-emit current state, one channel or all.
pub const MK_CMD_REPORT_STATE: u8 = 6;

/// Event kind.
pub const MK_EV_QUEUED: u8 = 1;
/// Event kind.
pub const MK_EV_STATE: u8 = 2;
/// Event kind.
pub const MK_EV_REFUSED: u8 = 3;
/// Event kind.
pub const MK_EV_DEPOT_NOT_STORING: u8 = 4;
/// Event kind.
pub const MK_EV_HEARD: u8 = 5;
/// Event kind.
pub const MK_EV_MESSAGE: u8 = 6;
/// Event kind.
pub const MK_EV_GAP: u8 = 7;
/// Event kind.
pub const MK_EV_INVITE_UPDATE: u8 = 8;
/// Event kind.
pub const MK_EV_CHECKED_AT: u8 = 9;
/// Event kind.
pub const MK_EV_STORAGE_FAULT: u8 = 10;
/// Event kind.
pub const MK_EV_STORAGE_RECOVERED: u8 = 11;
/// Event kind.
pub const MK_EV_DEPOT_STATE: u8 = 12;
/// Event kind, added in ABI 0.6: withdraw "depot not storing". Body
/// `depot (4)`.
pub const MK_EV_DEPOT_STORING: u8 = 13;
/// Event kind, added in ABI 0.8: show or withdraw "earlier messages on the
/// depot". Body `depot (4)`, `earlier (1)` (0 withdrawn, 1 shown). Sent again
/// at start for a depot that still has them after a restart.
pub const MK_EV_EARLIER_ON_DEPOT: u8 = 14;
/// Event kind, format 2: a channel was joined or updated. Body `ch, invite
/// version (2), valid_from (4), valid_until (4), n (1), n depots (4 each),
/// name`.
pub const MK_EV_CHANNEL: u8 = 15;
/// Event kind, format 2: a channel was removed. Body `ch`.
pub const MK_EV_CHANNEL_REMOVED: u8 = 16;
/// Event kind, format 2: client references held for a channel. Body `ch, n
/// (1), n x (ref (12), id (18))`, at most 32 entries.
pub const MK_EV_REFERENCES: u8 = 17;
/// Event kind, format 2: closes one `ReportState`. Body `all (1), ch`.
pub const MK_EV_REPORT_DONE: u8 = 18;

/// Time, passed on every stateful call.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct mk_now {
    /// Monotonic milliseconds since this boot.
    pub mono_ms: u64,
    /// Wall clock in Unix seconds, 0 if unknown.
    pub unix_s: u32,
}

impl From<mk_now> for Now {
    fn from(n: mk_now) -> Now {
        Now::new(n.mono_ms, (n.unix_s != 0).then_some(n.unix_s))
    }
}

/// The depot log as a block device (depot-store.md). With all four callbacks
/// set the log lives on the device and uses none of `heap_budget` beyond its
/// index: packets and epochs survive a reboot. `blank` is optional (see
/// below). With all four NULL only the
/// geometry is read and the log lives in RAM (for hosts and tests): it is
/// clamped to a quarter of `heap_budget` (when that is not 0), `mk_init`
/// returns `MK_ERR_ARG` if that is below the smallest log (five 4 KB
/// blocks), and packets are lost at every reboot. Some but not all callbacks
/// set is `MK_ERR_ARG`, as is a device whose worst-case index (for `max_channels`) exceeds half of
/// `heap_budget`. After a damaged record in an evicted segment, later
/// records in that segment are not reported by `drain_evictions`.
/// Callbacks return 0, or a negative value on failure.
#[repr(C)]
pub struct mk_storage_ops {
    pub ctx: *mut c_void,
    pub block_size: u32,
    pub block_count: u32,
    pub prog_size: u32,
    pub read: Option<unsafe extern "C" fn(*mut c_void, u32, u32, *mut u8, usize) -> i32>,
    pub prog: Option<unsafe extern "C" fn(*mut c_void, u32, u32, *const u8, usize) -> i32>,
    pub erase: Option<unsafe extern "C" fn(*mut c_void, u32) -> i32>,
    /// Durable on return.
    pub sync: Option<unsafe extern "C" fn(*mut c_void) -> i32>,
    /// Optional, added in ABI 0.4. Whether `len` bytes at `off` of `block`
    /// can be programmed without an erase: 1 yes, 0 no, negative on failure.
    /// NULL reads the range and takes all 0xFF as blank, which is right for
    /// NOR flash. A file or card, where the answer is always 1 and `erase`
    /// may be a no-op, must set it, or every start opens a new segment.
    pub blank: Option<unsafe extern "C" fn(*mut c_void, u32, u32, u32) -> i32>,
}

/// The event journal over two files on the platform's filesystem. Each file
/// holds at most half of `size_bytes`, records are appended durably by one
/// call per record, and `reset` removes a file durably. `len`, `read`,
/// `append` and `reset` return 0 on success or a negative value on failure;
/// `len` returns the file's byte count (0 if absent). Added in ABI 0.9.
#[repr(C)]
pub struct mk_journal_ops {
    pub ctx: *mut c_void,
    /// Whole journal size in bytes; each file holds at most half.
    pub size_bytes: u32,
    /// Bytes in file 0 or 1, 0 if absent, negative on failure.
    pub len: Option<unsafe extern "C" fn(*mut c_void, u8) -> i32>,
    /// Fill `len` bytes at `off`; 0 on success, negative on failure.
    pub read: Option<unsafe extern "C" fn(*mut c_void, u8, u32, *mut u8, usize) -> i32>,
    /// Append `len` bytes, durable on return; 0 on success, negative on failure.
    pub append: Option<unsafe extern "C" fn(*mut c_void, u8, *const u8, usize) -> i32>,
    /// Remove the file, durable on return; 0 on success, negative on failure.
    pub reset: Option<unsafe extern "C" fn(*mut c_void, u8) -> i32>,
}

/// The event journal on raw NOR flash: `blocks` consecutive erase blocks from
/// `first_block` of a device with `block_size`-byte blocks and a program unit
/// of `prog_size` bytes (1 to 4096, a power of two that divides `block_size`;
/// 16 with flash encryption). The core keeps its own segment headers and
/// records there and recovers after a power cut at any point, so the platform
/// gives plain storage callbacks and no filesystem. `read`, `prog`, `erase`
/// and `sync` return 0 on success or a negative value on failure; `prog`
/// offsets and lengths are multiples of `prog_size`, and `sync` may be a
/// no-op where `prog` and `erase` are durable on return. `blank` is
/// optional, as in `mk_storage_ops`: NULL reads the range and takes all 0xFF
/// as blank. The region needs 2 or more blocks, each at least one header and
/// one largest record. Added in ABI 0.10.
///
/// `reset_pending` and `set_reset_pending` (ABI 0.11) keep a one-bit
/// "journal reset pending" flag outside the journal region, in storage that
/// survives a power cut (an NVS key; not the journal partition). Both or
/// neither: one alone is `MK_ERR_ARG`. With them, `mk_journal_nor_reset` sets
/// the flag before it erases anything and clears it only after the new
/// header is synced, and `mk_init` reruns the reset first while the flag is
/// set, so a cut during a reset can never bring the old journal back, even
/// when no header can be read. Without them a reset has one residual: with
/// every header read failing, a cut after the first erase and reads
/// recovering afterwards can bring the old journal ID back with a lower next
/// sequence.
#[repr(C)]
pub struct mk_journal_nor_ops {
    pub ctx: *mut c_void,
    pub block_size: u32,
    pub prog_size: u32,
    /// First erase block the journal owns, counted from the start of the
    /// device the callbacks address.
    pub first_block: u32,
    /// Erase blocks the journal owns, 2 or more.
    pub blocks: u32,
    pub read: Option<unsafe extern "C" fn(*mut c_void, u32, u32, *mut u8, usize) -> i32>,
    pub prog: Option<unsafe extern "C" fn(*mut c_void, u32, u32, *const u8, usize) -> i32>,
    pub erase: Option<unsafe extern "C" fn(*mut c_void, u32) -> i32>,
    /// Durable on return.
    pub sync: Option<unsafe extern "C" fn(*mut c_void) -> i32>,
    pub blank: Option<unsafe extern "C" fn(*mut c_void, u32, u32, u32) -> i32>,
    /// Whether a journal reset was started and not finished: 1 yes, 0 no,
    /// negative on failure. Added in ABI 0.11.
    pub reset_pending: Option<unsafe extern "C" fn(*mut c_void) -> i32>,
    /// Sets (`on` 1) or clears (0) the flag, durable and atomic on return: 0
    /// on success, negative on failure. If setting fails the reset runs
    /// without the flag, as in ABI 0.10, and the platform log gets a line; if
    /// clearing fails the reset still stands, the log gets a line and the
    /// next `mk_init` repeats it. A flag that cannot be read counts as set.
    /// Added in ABI 0.11.
    pub set_reset_pending: Option<unsafe extern "C" fn(*mut c_void, u8) -> i32>,
}

/// The keyed copies of the depot's ceilings, for a log on a microSD card
/// (depot-store.md, Writing): a card may lose a run of trailing synced
/// records, so each ceiling raise is first saved here, in a keyed record in
/// internal flash, and read back at boot. Added in ABI 0.7. Not needed on
/// NOR flash. Used only with a block device in `mk_storage_ops`.
/// `save` returns 0 once the values are durable, a negative value on failure.
#[repr(C)]
pub struct mk_ceiling_ops {
    pub ctx: *mut c_void,
    /// The highest time ceiling saved, in seconds; 0 if none.
    pub time: Option<unsafe extern "C" fn(*mut c_void) -> u32>,
    /// The highest send ceiling saved for a channel slot and store epoch; 0 if none.
    pub send: Option<unsafe extern "C" fn(*mut c_void, u8, u16) -> u32>,
    /// Saves a raise durably: the time ceiling and, when `has_send` is not 0,
    /// the send ceiling for the slot and epoch.
    pub save: Option<unsafe extern "C" fn(*mut c_void, u32, u8, u8, u16, u32) -> i32>,
}

/// What the platform gives the core. Fields only ever append; `size` tells
/// the library which exist.
#[repr(C)]
pub struct mk_platform {
    /// `sizeof(mk_platform)`.
    pub size: u32,
    pub ctx: *mut c_void,
    /// Fill `len` bytes from a cryptographic random source. Must give true
    /// random bytes from the first call: the core draws keys and nonces from
    /// this hook.
    pub random: Option<unsafe extern "C" fn(*mut c_void, *mut u8, usize)>,
    /// Allocate, or return NULL if it cannot.
    pub alloc: Option<unsafe extern "C" fn(*mut c_void, usize, usize) -> *mut c_void>,
    pub free: Option<unsafe extern "C" fn(*mut c_void, *mut c_void, usize, usize)>,
    /// Bytes the core may hold at once; 0 for no limit. An allocation past it
    /// fails, which panics and so calls the `panic` hook.
    pub heap_budget: usize,
    /// Level 1 error to 4 debug; one plain-ASCII line, no newline.
    pub log: Option<unsafe extern "C" fn(*mut c_void, u8, *const c_char, usize)>,
    /// Required. Logs the message and resets or aborts; must not return.
    pub panic: Option<unsafe extern "C" fn(*mut c_void, *const c_char, usize)>,
    /// NULL without a depot role.
    pub store: *const mk_storage_ops,
    /// The first four bytes of this radio's public key, which name the
    /// member's messages. Added in ABI 0.1 after the sketch.
    pub own_prefix: [u8; 4],
    /// `MK_FEATURE_*` bits. Added in ABI 0.3.
    pub features: u32,
    /// Optional, added in ABI 0.5. Resize an allocation from `old_size` to
    /// `new_size` bytes, keeping its contents: return the new pointer, or
    /// NULL (leaving the old allocation valid) if it cannot. `align` is the
    /// allocation's alignment; the hook must honour it even when it is
    /// larger than malloc's own (firmware over-allocates for that). Without
    /// it the core allocates, copies and frees. Give it where the allocator
    /// shrinks in place (newlib, ESP-IDF): the depot index grows and shrinks.
    pub realloc:
        Option<unsafe extern "C" fn(*mut c_void, *mut c_void, usize, usize, usize) -> *mut c_void>,
    /// Added in ABI 0.5. Most channels the depot provisions, 1 to 9; 0 means
    /// 9. A provision past it is `MK_ERR_FULL`. The depot's worst-case index
    /// scales with it, so a depot of one to three channels fits more flash
    /// under the index limit. At init, a value below the channels the
    /// recovered store already holds is `MK_ERR_ARG`.
    pub max_channels: u32,
    /// Optional, added in ABI 0.7. The keyed ceiling copies a microSD depot
    /// needs; NULL on NOR flash and without a depot role. All three
    /// callbacks or none.
    pub ceiling: *const mk_ceiling_ops,
    /// Added in ABI 0.9. Most member channels the radio holds, 0 to 4. 0
    /// means no member role and exact ABI 0.8 behaviour, so a depot never
    /// takes a member op; companion images pass 2. More than 4 is
    /// `MK_ERR_ARG`. A join past the limit, or whose channel hash clashes
    /// with a held channel's and has a different secret, is `MK_ERR_FULL`.
    /// With a `heap_budget`, each channel needs the worst case of this
    /// build's member profile (`MEMBER_WORST_HEAP`: about 30 KB on 32-bit
    /// ARM, 85 KB elsewhere), else `mk_init` is `MK_ERR_ARG` (spec #343).
    pub max_member_channels: u32,
    /// Optional, added in ABI 0.9. The event journal over two files; NULL
    /// without one, and then `READ_EVENTS` answers `UNKNOWN_OP`. With it set
    /// `mk_init` opens the journal, every event is appended durably before
    /// `mk_poll_output` returns it and before any later record is offered,
    /// and `HELLO` reports the journal. Requires `max_member_channels` 1 to
    /// 4: with 0 it is `MK_ERR_ARG`, keeping exact ABI 0.8 behaviour. A
    /// failure to open is `MK_ERR_ARG` for a bad struct or size, or
    /// `MK_ERR_STORAGE` for a store failure.
    pub journal: *const mk_journal_ops,
    /// Optional, added in ABI 0.10. The event journal on raw NOR flash, which
    /// survives a power cut at any point; NULL without one. The same rules as
    /// `journal` apply, and the two are exclusive: both set is `MK_ERR_ARG`.
    /// A library built without its `journal-nor` feature (the nRF52 images)
    /// refuses this field with `MK_ERR_ARG`.
    /// A failure to open is `MK_ERR_ARG` for a bad struct and
    /// `MK_ERR_STORAGE` for a block too small for a record or a device read
    /// error. The firmware answers `MK_ERR_STORAGE` by erasing the journal's
    /// blocks and calling `mk_init` once more, which starts a new journal.
    pub journal_nor: *const mk_journal_nor_ops,
}

/// Counters and flags. Fields only ever append; `size` is set by the caller
/// to `sizeof(mk_status)` and the library fills what fits.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct mk_status {
    pub size: u32,
    /// `major << 16 | minor`.
    pub abi_version: u32,
    /// Bit 0 member, bit 1 depot.
    pub roles: u8,
    /// Depot: 0 running, 1 full, 2 stuck (the worst of its channels).
    pub store_state: u8,
    pub store_epoch: u16,
    pub held_packets: u32,
    /// Running time in seconds at which the oldest held packet arrived.
    pub oldest_held_s: u32,
    pub outbox_messages: u32,
    pub outputs_waiting: u32,
    pub tx_waiting: u32,
    pub rx_taken: u32,
    pub rx_ignored: u32,
    /// `MK_CAP_*` bits: work this radio does instead of the app.
    pub capabilities: u64,
    /// Highest command encoding it reads.
    pub command_version: u8,
    /// Bit 0 storage fault, bit 1 journal fault.
    pub faults: u8,
    pub heap_budget: u32,
    pub heap_used: u32,
    pub heap_peak: u32,
    pub last_error: i32,
    /// Depot: log space in bytes. Added in ABI 0.2.
    pub store_bytes: u32,
    /// Depot: bytes in live segments. Added in ABI 0.2.
    pub store_used: u32,
    /// Depot: running time in seconds at the last tick, the highest of its
    /// channels. Added in ABI 0.2.
    pub running_s: u32,
}

/// One depot channel, for provisioning (`mk_depot_channel_read`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct mk_depot_channel {
    pub channel_hash: u8,
    pub depot_id: [u8; 4],
    pub store_epoch: u16,
    pub held_packets: u32,
    /// Running time in seconds at which the oldest held packet arrived, as in
    /// `mk_status.oldest_held_s`; 0 when none is held.
    pub oldest_held_s: u32,
    pub area_path_count: u8,
    /// SHA-256 of the area path count and paths, bytes 0 to 3.
    pub area_paths_digest: [u8; 4],
}

/// The node, opaque to C.
pub struct mk_core {
    node: Node<PlatformRng>,
    /// The companion sub-protocol server. Its record writes share the one
    /// persist in flight with the node's.
    server: Server,
    /// The server's write is the one in flight.
    server_inflight: bool,
}

static CORE: Racy<Slot<mk_core>> = Racy::new(Slot::empty());
static BUSY: AtomicBool = AtomicBool::new(false);

/// Held for the length of one entry point. A platform callback that calls
/// back into the library finds it taken and gets `MK_ERR_STATE`.
struct Entered;

impl Entered {
    fn new() -> Result<Self, i32> {
        if BUSY.swap(true, Ordering::Acquire) {
            Err(MK_ERR_STATE)
        } else {
            Ok(Entered)
        }
    }
}

impl Drop for Entered {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Release);
    }
}

fn now(n: mk_now) -> Now {
    n.into()
}

/// The time a member call sees: the Meshkeep clock once `SET_CLOCK` has set
/// it, else the caller's `unix_s`. Depots read only `mono`, so are untouched.
fn member_now(core: &mk_core, n: mk_now) -> Now {
    let mut t = now(n);
    if let Some(u) = core.server.unix(t) {
        t.unix = Some(u);
    }
    t
}

/// Runs `f` on the node `c` names, with the library entered.
fn with_core<T>(
    c: *const mk_core,
    f: impl FnOnce(&mut mk_core) -> Result<T, i32>,
) -> Result<T, i32> {
    let _g = Entered::new()?;
    // SAFETY: single-threaded contract, and `Entered` stops re-entry; the
    // pointer must be the one `mk_init` returned, the address of the static.
    let slot = unsafe { &mut *CORE.get() };
    match slot.get_mut() {
        Some(core) if core::ptr::eq(core, c) => f(core),
        _ => Err(MK_ERR_ARG),
    }
}

fn done(what: &str, r: Result<(), i32>) -> i32 {
    match r {
        Ok(()) => MK_OK,
        Err(c) => {
            rt::log(1, format_args!("{what}: error {c}"));
            c
        }
    }
}

fn slice<'a>(p: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if p.is_null() {
        return Err(MK_ERR_ARG);
    }
    // SAFETY: the caller promises `len` readable bytes.
    Ok(unsafe { core::slice::from_raw_parts(p, len) })
}

/// Copies `src` to `dst` unless it is empty (`dst` may then be NULL).
unsafe fn put(dst: *mut u8, src: &[u8]) {
    if !src.is_empty() {
        // SAFETY: the caller checked `dst` has room for `src.len()`.
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len()) };
    }
}

/// The ABI version the library was built with, `major << 16 | minor`.
#[unsafe(no_mangle)]
pub extern "C" fn mk_abi_version() -> u32 {
    MK_ABI_MAJOR << 16 | MK_ABI_MINOR
}

/// Reads one `mk_platform` field if the caller's struct is long enough to
/// hold it, through a raw pointer so a shorter struct is never over-read.
macro_rules! field {
    ($p:expr, $size:expr, $f:ident, $t:ty) => {
        if $size >= core::mem::offset_of!(mk_platform, $f) + core::mem::size_of::<$t>() {
            // SAFETY: the field lies within the `size` bytes the caller gave.
            Some(unsafe { core::ptr::addr_of!((*$p).$f).read_unaligned() })
        } else {
            None
        }
    };
}

/// Validates the optional journal ops before the old node is dropped.
#[inline(never)]
unsafe fn check_journal(platform: *const mk_platform, size: usize) -> Result<(), i32> {
    let ops = field!(platform, size, journal, *const mk_journal_ops).unwrap_or(core::ptr::null());
    let nor =
        field!(platform, size, journal_nor, *const mk_journal_nor_ops).unwrap_or(core::ptr::null());
    if ops.is_null() && nor.is_null() {
        return Ok(());
    }
    // One journal only.
    if !ops.is_null() && !nor.is_null() {
        return Err(MK_ERR_ARG);
    }
    // A journal needs the member role; max_member_channels 0 is exact ABI
    // 0.8 behaviour.
    let max_member_channels = field!(platform, size, max_member_channels, u32).unwrap_or(0);
    if max_member_channels == 0 {
        return Err(MK_ERR_ARG);
    }
    if !nor.is_null() {
        // SAFETY: non-null; the platform promises a valid struct.
        let j = unsafe { &*nor };
        let (Some(_), Some(_), Some(_), Some(_)) = (j.read, j.prog, j.erase, j.sync) else {
            return Err(MK_ERR_ARG);
        };
        #[cfg(feature = "journal-nor")]
        if j.reset_pending.is_some() != j.set_reset_pending.is_some() {
            return Err(MK_ERR_ARG);
        }
        if j.block_size == 0
            || !j.prog_size.is_power_of_two()
            || j.prog_size > 4096
            || !j.block_size.is_multiple_of(j.prog_size)
            || j.blocks < 2
            || j.first_block.checked_add(j.blocks).is_none()
        {
            return Err(MK_ERR_ARG);
        }
        return Ok(());
    }
    // SAFETY: non-null; the platform promises a valid struct.
    let j = unsafe { &*ops };
    let (Some(_), Some(_), Some(_), Some(_)) = (j.len, j.read, j.append, j.reset) else {
        return Err(MK_ERR_ARG);
    };
    if j.size_bytes < meshkeep_core::proto::journal::MIN_SIZE {
        return Err(MK_ERR_ARG);
    }
    Ok(())
}

/// Opens the journal from `mk_platform.journal` or `journal_nor`, if present.
#[inline(never)]
unsafe fn open_journal(
    platform: *const mk_platform,
    size: usize,
) -> Result<Option<JournalHandle>, i32> {
    let nor =
        field!(platform, size, journal_nor, *const mk_journal_nor_ops).unwrap_or(core::ptr::null());
    if !nor.is_null() {
        #[cfg(feature = "journal-nor")]
        // SAFETY: non-null and validated by `check_journal`.
        return unsafe { open_journal_nor(&*nor) }.map(Some);
        #[cfg(not(feature = "journal-nor"))]
        return Err(MK_ERR_ARG);
    }
    let ops = field!(platform, size, journal, *const mk_journal_ops).unwrap_or(core::ptr::null());
    if ops.is_null() {
        return Ok(None);
    }
    // SAFETY: non-null and validated by `check_journal`.
    let j = unsafe { &*ops };
    let (Some(len), Some(read), Some(append), Some(reset)) = (j.len, j.read, j.append, j.reset)
    else {
        return Err(MK_ERR_ARG);
    };
    let store = CJournal {
        ctx: j.ctx,
        len,
        read,
        append,
        reset,
    };
    let mut rng = PlatformRng;
    let journal = JournalHandle::open(alloc::boxed::Box::new(store), j.size_bytes, &mut rng)
        .map_err(|()| MK_ERR_STORAGE)?;
    Ok(Some(journal))
}

/// The device and region of a validated `mk_journal_nor_ops`.
#[cfg(feature = "journal-nor")]
fn nor_device(
    j: &mk_journal_nor_ops,
) -> Result<
    (
        store::CStorage,
        meshkeep_core::proto::journal_nor::NorRegion,
    ),
    i32,
> {
    let (Some(read), Some(prog), Some(erase), Some(sync)) = (j.read, j.prog, j.erase, j.sync)
    else {
        return Err(MK_ERR_ARG);
    };
    let dev = store::CStorage {
        ctx: j.ctx,
        geo: meshkeep_core::depot::blockstore::Geometry {
            block_size: j.block_size,
            block_count: j.first_block + j.blocks,
            prog_size: j.prog_size,
        },
        read,
        prog,
        erase,
        sync,
        blank: j.blank,
    };
    let region = meshkeep_core::proto::journal_nor::NorRegion {
        first_block: j.first_block,
        blocks: j.blocks,
    };
    Ok((dev, region))
}

/// Opens the NOR journal over the platform's flash callbacks.
#[cfg(feature = "journal-nor")]
#[inline(never)]
fn open_journal_nor(j: &mk_journal_nor_ops) -> Result<JournalHandle, i32> {
    let (dev, region) = nor_device(j)?;
    let mut rng = PlatformRng;
    let mut marker = nor_marker(j);
    let marker = marker.as_mut().map(|m| m as &mut dyn ResetMarker);
    JournalHandle::open_nor(alloc::boxed::Box::new(dev), region, &mut rng, marker)
        .map_err(|()| MK_ERR_STORAGE)
}

/// The reset-pending flag of a validated `mk_journal_nor_ops`, if it has one.
#[cfg(feature = "journal-nor")]
fn nor_marker(j: &mk_journal_nor_ops) -> Option<CMarker> {
    Some(CMarker {
        ctx: j.ctx,
        get: j.reset_pending?,
        put: j.set_reset_pending?,
    })
}

/// The platform's reset-pending flag through its C callbacks.
#[cfg(feature = "journal-nor")]
struct CMarker {
    ctx: *mut c_void,
    get: unsafe extern "C" fn(*mut c_void) -> i32,
    put: unsafe extern "C" fn(*mut c_void, u8) -> i32,
}

#[cfg(feature = "journal-nor")]
impl ResetMarker for CMarker {
    fn pending(&mut self) -> Result<bool, ()> {
        // SAFETY: the platform's callback and context, single-threaded.
        match unsafe { (self.get)(self.ctx) } {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(()),
        }
    }
    fn note(&mut self, what: ResetNote) {
        let line = match what {
            ResetNote::ReadFailed => "journal reset flag unreadable, journal reset",
            ResetNote::SetFailed => "journal reset flag not set, reset without it",
            ResetNote::ClearFailed => "journal reset flag not cleared, reset repeats at boot",
        };
        rt::log(1, format_args!("{line}"));
    }
    fn set(&mut self, on: bool) -> Result<(), ()> {
        // SAFETY: as above.
        if unsafe { (self.put)(self.ctx, u8::from(on)) } == 0 {
            Ok(())
        } else {
            Err(())
        }
    }
}

/// Starts a new journal over the region of `platform.journal_nor`, whatever
/// it holds, for a journal that `mk_init` could not open (`MK_ERR_STORAGE`)
/// and for a journal that must go with the records (the panic guard). The
/// oldest segment's block is erased and given a new journal ID, which is
/// synced, before any other block is erased, so a power cut at any point
/// leaves the old journal whole or a state the next `mk_init` turns into a
/// new journal: the old ID never returns with a lower next sequence. It
/// reads only headers and survives read errors: blocks with no valid header
/// go first, then the oldest readable segment's block takes the new header,
/// then the other segments strictly older than the newest, then blocks whose
/// header cannot be read, and last the segments sharing the newest first
/// sequence. With no blank block and no two readable headers of different
/// first sequence no order is safe on its own; with the platform's
/// `reset_pending` and `set_reset_pending` the flag is set before the first
/// erase and cleared after the new header is synced, and `mk_init` reruns the
/// reset while it is set, so a cut anywhere is finished at the next boot and
/// the old journal never returns. Without the flag, a cut after the first
/// erase, with the headers readable again at the next boot, can bring the old
/// ID back with a lower next sequence. A flag that cannot be set is logged
/// and the reset runs without it; one that cannot be cleared is logged and
/// leaves the reset done (`MK_OK`), and the next `mk_init` repeats it. One
/// that cannot be read counts as set at `mk_init`. It runs
/// within the platform's `heap_budget`. The platform needs `random`,
/// `alloc`, `free`, `panic`, `max_member_channels` and `journal_nor` as for
/// `mk_init`; it drops any node, so call `mk_init` afterwards. Returns
/// `MK_OK`, `MK_ERR_ARG` (bad platform, `journal_nor` missing or the library
/// built without the NOR journal) or `MK_ERR_STORAGE` (a device error, with
/// the region as a cut would leave it, or a block too small for a record).
/// Added in ABI 0.10.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_journal_nor_reset(
    abi_major: u32,
    abi_minor: u32,
    platform: *const mk_platform,
) -> i32 {
    if abi_major != MK_ABI_MAJOR || (MK_ABI_MAJOR == 0 && abi_minor != MK_ABI_MINOR) {
        return MK_ERR_ABI;
    }
    if platform.is_null() {
        return MK_ERR_ARG;
    }
    let Ok(_g) = Entered::new() else {
        return MK_ERR_STATE;
    };
    // SAFETY: non-null; only the first four bytes are read to get `size`.
    let size = unsafe { core::ptr::addr_of!((*platform).size).read_unaligned() } as usize;
    let ctx = field!(platform, size, ctx, *mut c_void);
    let random = field!(platform, size, random, *const u8).flatten();
    let alloc = field!(platform, size, alloc, *const u8).flatten();
    let free = field!(platform, size, free, *const u8).flatten();
    let budget = field!(platform, size, heap_budget, usize).unwrap_or(0);
    let log = field!(platform, size, log, *const u8).flatten();
    let panic = field!(platform, size, panic, *const u8).flatten();
    let realloc = field!(platform, size, realloc, *const u8).flatten();
    if random.is_none() || alloc.is_none() || free.is_none() || panic.is_none() {
        return MK_ERR_ARG;
    }
    let nor =
        field!(platform, size, journal_nor, *const mk_journal_nor_ops).unwrap_or(core::ptr::null());
    if nor.is_null() {
        return MK_ERR_ARG;
    }
    // SAFETY: the platform pointer and `size` were validated above.
    if let Err(e) = unsafe { check_journal(platform, size) } {
        return e;
    }
    #[cfg(feature = "journal-nor")]
    {
        // SAFETY: single-threaded contract, `Entered` held.
        unsafe { (*CORE.get()).clear() };
        rt::set_hooks(
            Hooks {
                ctx: ctx.unwrap_or(core::ptr::null_mut()),
                random,
                alloc,
                free,
                realloc,
                log,
                panic,
            },
            budget,
        );
        // SAFETY: non-null and validated by `check_journal`.
        let j = unsafe { &*nor };
        let (mut dev, region) = match nor_device(j) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let mut rng = PlatformRng;
        let r = match nor_marker(j) {
            Some(mut m) => NorJournal::reset_marked(&mut dev, region, &mut rng, &mut m).map(|_| ()),
            None => NorJournal::reset(&mut dev, region, &mut rng),
        };
        match r {
            Ok(()) => MK_OK,
            Err(()) => MK_ERR_STORAGE,
        }
    }
    #[cfg(not(feature = "journal-nor"))]
    {
        let _ = (ctx, log, realloc, budget);
        MK_ERR_ARG
    }
}

/// Creates the one node. Pass `MK_ABI_MAJOR` and `MK_ABI_MINOR` from the
/// header; a different major, or minor while the major is 0, is `MK_ERR_ABI`.
/// Calling it again replaces the node. `random`, `alloc`, `free` and `panic`
/// are required.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_init(
    abi_major: u32,
    abi_minor: u32,
    platform: *const mk_platform,
    out: *mut *mut mk_core,
) -> i32 {
    if abi_major != MK_ABI_MAJOR || (MK_ABI_MAJOR == 0 && abi_minor != MK_ABI_MINOR) {
        return MK_ERR_ABI;
    }
    if platform.is_null() || out.is_null() {
        return MK_ERR_ARG;
    }
    let Ok(_g) = Entered::new() else {
        return MK_ERR_STATE;
    };
    // SAFETY: non-null; only the first four bytes are read to get `size`.
    let size = unsafe { core::ptr::addr_of!((*platform).size).read_unaligned() } as usize;
    // Fields past `size` do not exist for this caller and read as absent.
    let ctx = field!(platform, size, ctx, *mut c_void);
    let random = field!(platform, size, random, *const u8).flatten();
    let alloc = field!(platform, size, alloc, *const u8).flatten();
    let free = field!(platform, size, free, *const u8).flatten();
    let budget = field!(platform, size, heap_budget, usize).unwrap_or(0);
    let log = field!(platform, size, log, *const u8).flatten();
    let panic = field!(platform, size, panic, *const u8).flatten();
    let store = field!(platform, size, store, *const u8).unwrap_or(core::ptr::null());
    let ceiling =
        field!(platform, size, ceiling, *const mk_ceiling_ops).unwrap_or(core::ptr::null());
    let own_prefix = field!(platform, size, own_prefix, [u8; 4]).unwrap_or([0; 4]);
    let features = field!(platform, size, features, u32).unwrap_or(0);
    let realloc = field!(platform, size, realloc, *const u8).flatten();
    let max_channels = field!(platform, size, max_channels, u32).unwrap_or(0);
    let max_member_channels = field!(platform, size, max_member_channels, u32).unwrap_or(0);
    if random.is_none() || alloc.is_none() || free.is_none() || panic.is_none() {
        return MK_ERR_ARG;
    }
    if max_member_channels > 4 {
        return MK_ERR_ARG;
    }
    // Every member channel at its worst case must fit the budget: a member
    // role the budget cannot hold is refused here rather than running out of
    // heap later (spec #343).
    if budget != 0
        && (max_member_channels as usize).saturating_mul(node::MEMBER_WORST_HEAP) > budget
    {
        return MK_ERR_ARG;
    }
    // SAFETY: the platform pointer and `size` were validated above.
    if let Err(e) = unsafe { check_journal(platform, size) } {
        return e;
    }
    let mut copies = None;
    if !ceiling.is_null() {
        // SAFETY: non-null; the platform promises a valid struct.
        let c = unsafe { &*ceiling };
        match (c.time, c.send, c.save) {
            (Some(time), Some(send), Some(save)) => {
                copies = Some(store::CCeilings {
                    ctx: c.ctx,
                    time,
                    send,
                    save,
                });
            }
            (None, None, None) => {}
            _ => return MK_ERR_ARG,
        }
    }
    let mut device = None;
    let geometry = if store.is_null() {
        None
    } else {
        // SAFETY: non-null; the platform promises a valid struct.
        let s = unsafe { &*store };
        match (s.read, s.prog, s.erase, s.sync) {
            (Some(read), Some(prog), Some(erase), Some(sync)) => {
                device = Some(store::CStorage {
                    ctx: s.ctx,
                    geo: meshkeep_core::depot::blockstore::Geometry {
                        block_size: s.block_size,
                        block_count: s.block_count,
                        prog_size: s.prog_size,
                    },
                    read,
                    prog,
                    erase,
                    sync,
                    blank: s.blank,
                });
            }
            (None, None, None, None) if s.blank.is_none() => {}
            _ => return MK_ERR_ARG,
        }
        Some((s.block_count, s.block_size))
    };
    // Drop any earlier node under the old hooks, then install the new ones.
    // SAFETY: single-threaded contract, `Entered` held.
    unsafe { (*CORE.get()).clear() };
    rt::set_hooks(
        Hooks {
            ctx: ctx.unwrap_or(core::ptr::null_mut()),
            random,
            alloc,
            free,
            realloc,
            log,
            panic,
        },
        budget,
    );
    // Open the journal while only the hooks and platform are live.
    // SAFETY: the platform pointer and `size` were validated above.
    let journal = match unsafe { open_journal(platform, size) } {
        Ok(j) => j,
        Err(e) => {
            // SAFETY: single-threaded contract, `Entered` held.
            unsafe { (*CORE.get()).clear() };
            return e;
        }
    };
    // A quarter of the budget bounds the RAM log; the rest is the machines'.
    let log_cap = (budget != 0).then_some(budget / 4);
    let mut node = Node::new(PlatformRng, own_prefix, geometry, log_cap);
    node.max_channels = match max_channels as usize {
        0 => meshkeep_core::depot::store::MAX_CHANNELS,
        n => n.min(meshkeep_core::depot::store::MAX_CHANNELS),
    };
    node.max_member_channels = max_member_channels as usize;
    if geometry.is_some()
        && let Err(e) = node.open_log(device, copies)
    {
        // SAFETY: single-threaded contract, `Entered` held.
        unsafe { (*CORE.get()).clear() };
        return e;
    }
    let mut server = Server::new(sp::Config {
        depot: geometry.is_some(),
        espnow: features & MK_FEATURE_ESPNOW != 0,
        member: max_member_channels != 0,
    });
    if let Some(journal) = journal {
        node.set_journal(journal.clone());
        server.set_journal(journal);
    }
    // SAFETY: single-threaded contract, `Entered` held.
    let slot = unsafe { &mut *CORE.get() };
    let core = slot.insert(mk_core {
        node,
        server,
        server_inflight: false,
    });
    // SAFETY: `out` is non-null.
    unsafe { *out = core };
    MK_OK
}

/// Gives back one stored record, before `mk_start`. Records may come before
/// or after `mk_configure`; they wait for the invite or depot channel they
/// belong to. A record of a newer format returns `MK_ERR_VERSION`: keep it;
/// `mk_start` then refuses with `MK_ERR_VERSION` for the whole node.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_restore(
    c: *mut mk_core,
    key: *const u8,
    value: *const u8,
    len: usize,
) -> i32 {
    let r = with_core(c, |core| {
        let k: [u8; MK_KEY_LEN] = slice(key, MK_KEY_LEN)?.try_into().map_err(|_| MK_ERR_ARG)?;
        let v = slice(value, len)?;
        let key = node::record_key(&k);
        if core.node.started() {
            return Err(MK_ERR_STATE);
        }
        match core.server.restore(&key, v) {
            Ok(true) => Ok(()),
            Ok(false) => core.node.restore(&key, v),
            Err(e) => Err(node::code(&e)),
        }
    });
    done("mk_restore", r)
}

/// Provisions every depot channel record given back by `mk_restore`, then
/// arms the machines.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_start(c: *mut mk_core, n: mk_now) -> i32 {
    let r = with_core(c, |core| {
        if core.node.started() {
            return Err(MK_ERR_STATE);
        }
        let raw = now(n);
        for rec in core.server.depot_records() {
            // A record the node refuses is logged and skipped; the rest
            // still start.
            if let Err(e) = core.node.configure(raw, MK_CFG_DEPOT_CHANNEL, rec) {
                rt::log(1, format_args!("mk_start: depot channel record: error {e}"));
            }
        }
        let t = member_now(core, n);
        core.node.start(t)?;
        core.server.start(raw);
        Ok(())
    });
    done("mk_start", r)
}

/// Applies one configuration item; `kind` is `MK_CFG_*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_configure(
    c: *mut mk_core,
    n: mk_now,
    kind: u8,
    bytes: *const u8,
    len: usize,
) -> i32 {
    let r = with_core(c, |core| {
        let t = member_now(core, n);
        core.node.configure(t, kind, slice(bytes, len)?)
    });
    done("mk_configure", r)
}

/// A user action, encoded in the command format: first byte `MK_FORMAT` or
/// `MK_FORMAT_2`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_command(c: *mut mk_core, n: mk_now, cmd: *const u8, len: usize) -> i32 {
    let r = with_core(c, |core| {
        let t = member_now(core, n);
        core.node.command(t, slice(cmd, len)?)
    });
    done("mk_command", r)
}

/// Every raw packet the radio decodes. Returns `MK_RX_IGNORED`,
/// `MK_RX_TAKEN` or an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_rx(
    c: *mut mk_core,
    n: mk_now,
    raw: *const u8,
    len: usize,
    snr_x4: i8,
    rssi_dbm: i16,
) -> i32 {
    let r = with_core(c, |core| {
        let t = member_now(core, n);
        core.node.on_rx(t, slice(raw, len)?, snr_x4, rssi_dbm)
    });
    match r {
        Ok(true) => MK_RX_TAKEN,
        Ok(false) => MK_RX_IGNORED,
        Err(e) => done("mk_rx", Err(e)),
    }
}

/// Runs what is due. Call it when the clock reaches `mk_next_deadline` and
/// after any other call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_tick(c: *mut mk_core, n: mk_now) -> i32 {
    let r = with_core(c, |core| {
        let raw = now(n);
        let t = member_now(core, n);
        core.node.tick(t)?;
        core.server.tick(raw);
        Ok(())
    });
    done("mk_tick", r)
}

/// When to call `mk_tick` next, in monotonic ms, or `MK_NO_DEADLINE`. The
/// host also calls `mk_poll_tx` after every call and whenever the radio
/// becomes free; a deadline covers a transmit only while the turnaround
/// holds it back.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_next_deadline(c: *const mk_core) -> u64 {
    with_core(c, |core| {
        let a = core.node.next_deadline();
        let b = core.server.next_deadline();
        Ok(match (a, b) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        })
    })
    .map_or(MK_NO_DEADLINE, |d| d.unwrap_or(MK_NO_DEADLINE))
}

/// Takes the next output. Returns 1 and fills the item, 0 if none is
/// waiting, or an error. `key` is untouched for events. After a persist
/// nothing more comes until `mk_persist_done`. On `MK_ERR_BUFFER` the item
/// stays queued and `*len` is the size it needs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_poll_output(
    c: *mut mk_core,
    kind: *mut u8,
    key: *mut u8,
    buf: *mut u8,
    cap: usize,
    len: *mut usize,
) -> i32 {
    let r = with_core(c, |core| {
        if kind.is_null() || key.is_null() || len.is_null() || (buf.is_null() && cap > 0) {
            return Err(MK_ERR_ARG);
        }
        // One persist in flight across the node and the server.
        if core.server_inflight {
            return Ok(0);
        }
        if !core.node.journal_blocked()
            && !core.node.persist_in_flight()
            && let Some((k, v)) = core.server.peek_output()
        {
            // SAFETY: `len` is non-null.
            unsafe { *len = v.len() };
            if v.len() > cap {
                return Err(MK_ERR_BUFFER);
            }
            let mut kb = [0u8; MK_KEY_LEN];
            kb[0] = k.class;
            kb[1..].copy_from_slice(&k.id);
            // SAFETY: pointers checked; `cap` bytes are writable and the
            // value fits.
            unsafe {
                *kind = MK_OUT_PERSIST;
                put(key, &kb);
                put(buf, v);
            }
            core.server.poll_output();
            core.server_inflight = true;
            return Ok(1);
        }
        match core.node.poll_output(cap) {
            Err(MK_ERR_BUFFER) => {
                // SAFETY: `len` is non-null.
                unsafe { *len = core.node.needed() };
                Err(MK_ERR_BUFFER)
            }
            Err(e) => Err(e),
            Ok(None) => Ok(0),
            Ok(Some(o)) => {
                // SAFETY: pointers checked; `cap` bytes are writable and the
                // value fits.
                unsafe {
                    *kind = o.kind;
                    if o.kind == MK_OUT_PERSIST {
                        put(key, &o.key);
                    }
                    put(buf, &o.value);
                    *len = o.value.len();
                }
                Ok(1)
            }
        }
    });
    r.unwrap_or_else(|e| done("mk_poll_output", Err(e)))
}

/// Answers the last persist: `ok` only once the record is durable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_persist_done(c: *mut mk_core, n: mk_now, ok: bool) -> i32 {
    let r = with_core(c, |core| {
        if core.server_inflight {
            core.server_inflight = false;
            core.server.persist_done(now(n), ok);
            Ok(())
        } else {
            let t = member_now(core, n);
            core.node.persist_done(t, ok)
        }
    });
    done("mk_persist_done", r)
}

/// Takes the next packet to transmit, in transmit order. Returns 1 and
/// fills it, 0 if none is due, or an error. `tx_class` is `MK_TX_*`. On
/// `MK_ERR_BUFFER` the packet stays queued and `*len` is its size.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_poll_tx(
    c: *mut mk_core,
    n: mk_now,
    buf: *mut u8,
    cap: usize,
    len: *mut usize,
    tx_class: *mut u8,
) -> i32 {
    let r = with_core(c, |core| {
        if len.is_null() || tx_class.is_null() || (buf.is_null() && cap > 0) {
            return Err(MK_ERR_ARG);
        }
        // Outputs before transmits, the server's records included.
        if core.node.started() && (core.server_inflight || core.server.output_ready()) {
            return Ok(0);
        }
        let t = member_now(core, n);
        match core.node.poll_transmit(t, cap) {
            Err(MK_ERR_BUFFER) => {
                // SAFETY: `len` is non-null.
                unsafe { *len = core.node.needed() };
                Err(MK_ERR_BUFFER)
            }
            Err(e) => Err(e),
            Ok(None) => Ok(0),
            Ok(Some(t)) => {
                // SAFETY: pointers checked; `cap` bytes are writable and the
                // packet fits.
                unsafe {
                    put(buf, &t.raw);
                    *len = t.raw.len();
                    *tx_class = t.class;
                }
                Ok(1)
            }
        }
    });
    r.unwrap_or_else(|e| done("mk_poll_tx", Err(e)))
}

/// Added after the sketch. If the packet `mk_poll_tx` last returned is an
/// outbox packet, returns 1 and its handle: report it on air with the
/// transmitted command. Returns 0 otherwise.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_last_tx_handle(c: *const mk_core, handle: *mut u32) -> i32 {
    with_core(c, |core| {
        if handle.is_null() {
            return Err(MK_ERR_ARG);
        }
        Ok(match core.node.last_handle() {
            Some(h) => {
                // SAFETY: non-null.
                unsafe { *handle = h };
                1
            }
            None => 0,
        })
    })
    .unwrap_or_else(|e| e)
}

/// Fills a status record.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_status_read(c: *const mk_core, out: *mut mk_status) -> i32 {
    let r = with_core(c, |core| {
        if out.is_null() {
            return Err(MK_ERR_ARG);
        }
        let node = &core.node;
        let d = node.depot_summary();
        let m = node.member_status().unwrap_or_default();
        let (used, peak, budget) = rt::heap();
        let caps = proto::capabilities(node.roles());
        let mut s = mk_status {
            size: core::mem::size_of::<mk_status>() as u32,
            abi_version: mk_abi_version(),
            roles: node.roles(),
            store_state: d.state,
            store_epoch: d.epoch,
            held_packets: d.held,
            oldest_held_s: d.oldest_s,
            outbox_messages: m.outbox_messages,
            outputs_waiting: d.outputs + m.outputs_waiting,
            tx_waiting: d.pending + m.tx_waiting,
            rx_taken: node.counters.rx_taken,
            rx_ignored: node.counters.rx_ignored,
            capabilities: caps,
            command_version: node.format(),
            faults: u8::from(m.storage_fault)
                | core.server.faults()
                | u8::from(node.node_fault())
                | (u8::from(node.journal_fault()) << 1),
            heap_budget: budget as u32,
            heap_used: used as u32,
            heap_peak: peak as u32,
            last_error: node.counters.last_error,
            store_bytes: d.store_bytes,
            store_used: d.store_used,
            running_s: d.running_s,
        };
        // SAFETY: non-null; only the caller's `size` bytes are written.
        unsafe {
            let have = core::ptr::addr_of!((*out).size).read_unaligned() as usize;
            let want = have.min(core::mem::size_of::<mk_status>());
            if want < 4 {
                return Err(MK_ERR_ARG);
            }
            s.size = want as u32;
            core::ptr::copy_nonoverlapping(
                (&s as *const mk_status).cast::<u8>(),
                out.cast::<u8>(),
                want,
            );
        }
        Ok(())
    });
    done("mk_status_read", r)
}

/// Fills `out` for the depot channel at `index` in slot order. Returns 1, or
/// 0 at or past the last.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_depot_channel_read(
    c: *const mk_core,
    index: u8,
    out: *mut mk_depot_channel,
) -> i32 {
    with_core(c, |core| {
        if out.is_null() {
            return Err(MK_ERR_ARG);
        }
        let Some(i) = core.node.depot_channel(index) else {
            return Ok(0);
        };
        // SAFETY: non-null; one whole struct is written.
        unsafe {
            out.write(mk_depot_channel {
                channel_hash: i.hash,
                depot_id: i.id,
                store_epoch: i.epoch,
                held_packets: i.held,
                oldest_held_s: i.oldest_s,
                area_path_count: i.path_count,
                area_paths_digest: i.digest,
            })
        };
        Ok(1)
    })
    .unwrap_or_else(|e| e)
}

/// Fills `out` with the body of the `DEPOT_ANNOUNCEMENTS` response for the
/// depot channel at `index` in slot order: channels (1), then, if the index
/// names a channel, k (1) and k entries of depot time (4, little-endian),
/// kind (1), where (1) and prefixes (1), newest first. `*len` is the length
/// written, or on `MK_ERR_BUFFER` the length needed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_depot_announcements_read(
    c: *const mk_core,
    index: u8,
    out: *mut u8,
    cap: usize,
    len: *mut usize,
) -> i32 {
    let r = with_core(c, |core| {
        if len.is_null() || (out.is_null() && cap > 0) {
            return Err(MK_ERR_ARG);
        }
        let mut body = alloc::vec::Vec::new();
        body.push(core.node.depot_count());
        if let Some(log) = core.node.depot_announcements(index) {
            body.push(log.len() as u8);
            for a in &log {
                body.extend_from_slice(&a.depot_time.to_le_bytes());
                body.extend_from_slice(&[a.kind, a.where_, a.prefixes]);
            }
        }
        // SAFETY: `len` is non-null.
        unsafe { *len = body.len() };
        if body.len() > cap {
            return Err(MK_ERR_BUFFER);
        }
        // SAFETY: `cap` bytes are writable and the body fits.
        unsafe { put(out, &body) };
        Ok(())
    });
    done("mk_depot_announcements_read", r)
}

/// One companion frame from a client, without the serial `<` or `>` and
/// length. `transport` is `MK_TRANSPORT_*`; `client` is the host's ID for
/// the connection on that transport, and a session belongs to the pair. Returns 1 for a Meshkeep frame, whose one reply comes
/// from `mk_proto_poll`, or 0 for any other frame, which the host handles as
/// stock. Give every frame a client sends: a stock frame discards a partial
/// Meshkeep transfer, and `CMD_DEVICE_QUERY` or `CMD_APP_START` ends the
/// session. Drain `mk_poll_output` afterwards as after any call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_proto_rx(
    c: *mut mk_core,
    n: mk_now,
    transport: u8,
    client: u8,
    frame: *const u8,
    len: usize,
) -> i32 {
    let r = with_core(c, |core| {
        if !core.node.started() {
            return Err(MK_ERR_STATE);
        }
        let t = Transport::from_u8(transport).ok_or(MK_ERR_ARG)?;
        let f = slice(frame, len)?;
        let mut rng = PlatformRng;
        Ok(
            match core
                .server
                .rx(member_now(core, n), t, client, f, &mut core.node, &mut rng)
            {
                sp::Rx::Meshkeep => 1,
                sp::Rx::Stock => 0,
            },
        )
    });
    r.unwrap_or_else(|e| done("mk_proto_rx", Err(e)))
}

/// Takes the next frame to send. Returns 1 and fills `transport`, `client`,
/// the frame and `flags`, 0 if none is ready, or an error. A reply that reports a
/// write waits until `mk_persist_done` says it is durable. On
/// `MK_ERR_BUFFER` the frame stays queued and `*len` is its size. With
/// `MK_PROTO_WIPE` in `flags`: reset as that flag says. A frame for a
/// client that has gone is dropped, but its flags still apply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_proto_poll(
    c: *mut mk_core,
    n: mk_now,
    transport: *mut u8,
    client: *mut u8,
    buf: *mut u8,
    cap: usize,
    len: *mut usize,
    flags: *mut u8,
) -> i32 {
    let r = with_core(c, |core| {
        if transport.is_null()
            || client.is_null()
            || len.is_null()
            || flags.is_null()
            || (buf.is_null() && cap > 0)
        {
            return Err(MK_ERR_ARG);
        }
        core.server.tick(now(n));
        let settled = !core.node.records_unsaved();
        core.server.set_member_settled(settled);
        let Some(rp) = core.server.peek() else {
            return Ok(0);
        };
        // SAFETY: pointers checked.
        unsafe { *len = rp.frame.len() };
        if rp.frame.len() > cap {
            return Err(MK_ERR_BUFFER);
        }
        // SAFETY: pointers checked; `cap` bytes are writable and the frame
        // fits.
        unsafe {
            *transport = rp.transport as u8;
            *client = rp.client;
            *flags = if rp.wipe { MK_PROTO_WIPE } else { 0 };
            put(buf, &rp.frame);
        }
        core.server.poll();
        Ok(1)
    });
    r.unwrap_or_else(|e| done("mk_proto_poll", Err(e)))
}

/// The client's session ended: its connection closed, its DTR dropped, a CLI
/// line came on its serial port, or its WebSocket closed. Ends its unlock
/// and discards a partial transfer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_proto_session_end(c: *mut mk_core, transport: u8, client: u8) -> i32 {
    let r = with_core(c, |core| {
        let t = Transport::from_u8(transport).ok_or(MK_ERR_ARG)?;
        core.server.session_end(t, client);
        Ok(())
    });
    done("mk_proto_session_end", r)
}

/// Takes the Meshkeep wall clock time set by `SET_CLOCK`, once after each
/// `SET_CLOCK`: returns 1 and writes Unix seconds, or 0 when none is waiting.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_clock_take(c: *mut mk_core, unix_s: *mut u32) -> i32 {
    let r = with_core(c, |core| {
        if unix_s.is_null() {
            return Err(MK_ERR_ARG);
        }
        match core.server.clock_take() {
            Some(u) => {
                // SAFETY: non-null.
                unsafe { *unix_s = u };
                Ok(1)
            }
            None => Ok(0),
        }
    });
    r.unwrap_or_else(|e| done("mk_clock_take", Err(e)))
}

/// The depot settings in effect: ESP-NOW 0 off or 1 on, and its channel 1 to
/// 13; both 0 without `MK_FEATURE_ESPNOW`. Read again after each
/// `DEPOT_SETTINGS` reply: they take effect at once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mk_depot_settings_read(
    c: *const mk_core,
    espnow: *mut u8,
    channel: *mut u8,
) -> i32 {
    let r = with_core(c, |core| {
        if espnow.is_null() || channel.is_null() {
            return Err(MK_ERR_ARG);
        }
        let s = core.server.settings();
        // SAFETY: non-null.
        unsafe {
            *espnow = s.espnow;
            *channel = s.channel;
        }
        Ok(())
    });
    done("mk_depot_settings_read", r)
}

#[cfg(test)]
mod e2e_tests;
#[cfg(test)]
mod tests;
