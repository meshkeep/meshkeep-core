# First packet fit experiment

This is an offline comparison for [the local handover programme](https://github.com/meshkeep/meshkeep-spec/issues/380). These frames are test data. Do not send them, provision their keys or use them as an allocation of an application type.

## A three-byte change saves a whole block

At the receiving end of a scoped flood through two repeaters with three-byte hashes, allow 12 bytes for the raw packet header, scope and path, then three bytes for the group envelope. The [group reader](https://github.com/meshkeep/meshkeep-firmware/blob/e8ca307f23608dd3f1dc8b0b2d4359e3778b089c/src/helpers/BaseChatMesh.cpp#L443-L461) also expects a two-byte application type and a length byte inside the encrypted part.

| Group data | Before padding | After padding | Raw at origin | Raw after two hops | Receive log |
| --- | ---: | ---: | ---: | ---: | ---: |
| 32 request + 96 object + 16 admission | 147 | 160 | 169 | 175 | 178 |
| 32 request + 94 object + 16 admission | 145 | 160 | 169 | 175 | 178 |
| 32 request + 93 object + 16 admission | 144 | 144 | 153 | 159 | 162 |

At 96 bytes the original packet fits the 169-byte comparison ceiling exactly. The first repeater takes it past that ceiling. A two-hop receive log at maximum hash width even exceeds the [176-byte companion frame limit](https://github.com/meshkeep/meshkeep-spec/blob/b41af442b08c02a6f062069a7a91e13c5a9af09d/docs/firmware-facts.md). The 93-byte candidate keeps the 32-byte UTF-8 text, full admission tag and signature. The ten remaining raw bytes cannot accommodate another encrypted block.

## Reproduction

Run these from the workspace root with the locked dependency graph and Python with `cryptography` installed.

```sh
cargo test --locked -p meshkeep-handover --test frames
python3 tools/crosscheck/handover.py
```

The [Rust encoder and tests](tests/frames.rs) generate [81 command and receive-log pairs](tests/frames.json). The [separate Python decoder](../../tools/crosscheck/handover.py) reads the frozen files without calling Rust. It checks the two endpoints, route order, fields, authentication and recovered text. Invalid lengths, unrecognised subjects, wrong signer and invalid objects must be refused. To intentionally replace vectors use `WRITE_HANDOVER_FRAMES=1` on the Rust command in an isolated checkout, review the changes and rerun both commands without it.

The simulator passes each packet over a clean line of zero, one and two stock repeater models at each hash width. Flood paths grow. Directed paths shrink. The last forwarding repeater [removes the count](https://github.com/meshkeep/meshkeep-firmware/blob/e8ca307f23608dd3f1dc8b0b2d4359e3778b089c/src/Mesh.cpp#L336) and [keeps the hash width](https://github.com/meshkeep/meshkeep-firmware/blob/e8ca307f23608dd3f1dc8b0b2d4359e3778b089c/src/Packet.h#L77-L88). The receive log must reflect that, even though a freshly originated zero-hop packet starts at width code zero.

| Test message | Raw sent | Raw received | Send command | Receive log |
| --- | ---: | ---: | ---: | ---: |
| Scoped offer | 153 | 159 | 155 | 162 |
| Directed offer | 156 | 150 | 158 | 153 |
| Acceptance or full refusal | 141 | 135 | 143 | 138 |
| Status or fetch request | 79 | 73 | 81 | 76 |
| Inventory request | 75 | 69 | 77 | 72 |
| One-entry signed page | 137 | 131 | 139 | 134 |
| Fetch result | 149 | 143 | 151 | 146 |

Sizes above use two repeaters and three-byte hashes. Radio preamble, serial framing and link-layer overhead are excluded. Companion tests exercise the actual client against a simulated transport. With no channel slot and the host disconnected, the raw receive log was lost. A successful flood also failed to produce a return on a broken reverse path. The simulator suppressed an exact duplicate, passed a fresh request, and rejected a stale first hop and a disallowed flood. These are controlled examples, not timing results.

## What is inside

- The public vector uses fixed synthetic keys and a single fixed message. All numbers in the test fields are little-endian. A 32-byte header contains version and kind, 8-byte site and period selectors, a 12-byte request ID and a 2-byte profile. Path fields carry a descriptor and zero to six hash bytes.
- A 12-byte fixture nonce, 53 encrypted bytes and the 16-byte ChaCha20-Poly1305 tag form the 93-byte object. The plaintext has a 12-byte stream identity, 8-byte sequence, 8-byte authored time, 4-byte period, length and 32 bytes of text. The final character takes two bytes. The test refuses a further byte.
- The outer scoped transport uses the ordinary group envelope. Its channel key is separate from the member content key. The site can open the transport and validate the 16-byte admission tag without receiving the member key. The tag sits inside the declared data. Directed offers, queries and fetch results use the custom directed path.
- The candidate signs the 62 response bytes, route hint and full object digest with a site-specific Ed25519 key. A 16-byte on-air reference alone cannot validate the answer. A refusal has a distinct outcome and zero remaining time. The signed one-entry inventory shows an initial page only.

## Still open

The fixed keys, nonce, times, selectors, authorisation and requests only make the examples reproducible. A live implementation needs appropriate key provisioning, nonce and request uniqueness across restart, unambiguous selection, expiry, rotation and recovery. The temporary application type requires a coexistence check. The route controls use model repeaters. Test actual companions, ordinary client traffic, other applications sharing the short channel identifier and radio availability separately.

## One file-backed journey

[The integrated test](tests/frames/journey.rs) takes a 32-byte UTF-8 report through a clean two-repeater model, drops the signed reply on the reverse link and changes to a separately provisioned directed path. East reopens its own store and uses only the received request to identify the object. The retry earns a response with 60 fewer simulated seconds left. An interrupted sender journal update leaves the task unconfirmed. A successful update keeps the signed answer and the sender can verify it again after reopening. Redelivery gives no additional time.

The test takes the author's directory offline, advances East's clock ten hours and gives a new member a fresh radio model and an empty history. That member asks for a signed one-entry inventory, requests the referenced object, checks and opens it and commits one report. An independent pair of runs gives a signed refusal on a full depot and no response after a short write.

Run `cargo test --locked -p meshkeep-handover --test frames journey::`. The 30-second steps flush queued simulation events. They are not latency measurements. The staged journey uses the raw packet endpoints. The companion and independently decoded fixtures above remain separate controls.

The harness maps a pre-provisioned scope to one period and member role. The depot keys an opaque object by its full digest. The member learns the stream and sequence only inside the opened object. For this comparison the request's twelve bytes carry a four-byte common simulation deadline and eight bytes derived from the local attempt identifier. The original sender time and authority are not proof supplied by a peer. Ambiguous matches are refused. Before deployment resolve freshness across unsynchronised clocks, real selector allocation, authorisation of requests, multiple pages, duplicate costs, concurrent traffic, physical storage and recovery. No claim of service reliability follows from this run.
