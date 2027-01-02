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

## Sharing a repeater

How much time between two button presses would avoid interference? In one run even five seconds was insufficient. The relay started forwarding just **nine milliseconds** before the other transmitter started. The model needs twenty milliseconds to sense that the channel is busy. This is a counterexample to a spacing rule in this model. It cannot determine an operating rule for real receivers.

The [coexistence test](tests/frames/coexistence.rs) puts two senders out of earshot of one another, each in two-way contact with one shared repeater. A fourth station hears the repeater. There is no random link loss. The offer has no reply in this experiment. One background case uses group chat with the same outer channel selector and key. The other uses a 36-byte synthetic payload on a directed text path. The latter measures forwarding only, without an addressed peer decoding the text.

Hold the ordinary send at ten seconds and move the offer in 250 ms steps from ten seconds earlier to ten seconds later. For each offset, run seeds 0 through 100 both with and without the offer. In all 16,362 controls the ordinary packet reached the far endpoint. Counts below are per 101 paired runs. They count packet reception. No member display, depot acceptance or deadline follows from them.

| Offer starts relative to ordinary traffic | Chat received | Offer received with chat | Directed packet received | Offer received with directed packet |
| --- | ---: | ---: | ---: | ---: |
| 5 seconds earlier | 100 | 101 | 100 | 101 |
| 1 second earlier | 0 | 0 | 0 | 0 |
| Together | 0 | 0 | 0 | 0 |
| 1 second later | 101 | 100 | 101 | 96 |
| 5 seconds later | 101 | 101 | 101 | 101 |

The first sweep assumed all five-second offsets would work. After the failure, extend the range in both directions and retain the original point. On seed 74 the offer starts at 5,000 ms, reaches the repeater at 6,460 ms and is forwarded at 9,991 ms. The other station starts at 10,000 ms, before carrier sense registers the transmission. Test only the other station's sensing delay at 1, 5, 9, 10, 20 and 40 ms. Both packets arrive for the first three settings. Only the offer survives for the last three. These are paired counterfactuals. There is no distribution of real button presses in this sample. More repeats of the same model cannot settle actual sensing or capture.

There is a separate application check. The old trial opener rejects the new group data. The test reader rejects old trial data, ordinary chat and directed text. The companion client decodes successive data types in the same slot without conflating them. The [coexistence tests](tests/frames/coexistence.rs) now send encoded packets into the [simulated companion](../meshkeep-sim/src/companion/group.rs) and decode the resulting frames with the companion client.

### What shares the offline queue?

In the [pinned firmware](https://github.com/meshcore-dev/MeshCore/blob/a2921870ce519bc05db29e1a8aa6d717ba19624c/src/Mesh.cpp#L225-L248), the one-byte channel selector can identify up to four candidate slots for checking. The first valid outer tag selects the secret. The [group decoder](https://github.com/meshcore-dev/MeshCore/blob/a2921870ce519bc05db29e1a8aa6d717ba19624c/src/helpers/BaseChatMesh.cpp#L405-L460) reads an application type and length. It has no knowledge of Meshkeep admission. An offer with an invalid inner admission tag reached the channel queue but failed the host's offer check. Bad outer tags and an impossible application length produced raw logs only.

A configured slot with the same secret accepted all three examples while disconnected. These were ordinary chat, the earlier trial and a cold offer. After reconnection the host received each once, including the correct types and complete flood descriptors. The descriptor 0x82 means two three-byte hashes. The [queued frame](https://github.com/meshcore-dev/MeshCore/blob/a2921870ce519bc05db29e1a8aa6d717ba19624c/examples/companion_radio/MyMesh.cpp#L588-L615) omits the hash bytes themselves. It cannot supply the directed return path carried in the raw log.

With one oldest channel message and fifteen intervening trial records, an offer displaced the oldest chat. Reversing the order displaced the offer. A repeated copy of the evicted packet did not restore it. Unconfigured slots got no queued copy. A power cycle lost pending messages and retained the configured slot in the model.

Run `cargo test --locked -p meshkeep-handover --test frames coexistence::` and `cargo test --locked -p meshkeep-sim --lib companion::`. The selector test supplies the candidate list directly after lookup and checks all five positions against the four-candidate limit. The full packet tests share one secret. This model covers channel entries only. Private messages sharing the queue, actual slots with identical selectors, hardware buffering and application registration remain open.

Run `cargo test --locked -p meshkeep-handover --test frames coexistence`. The test checks [all 162 rows](tests/frames/coexistence.csv) including collisions and repeater transmissions. To refresh after an intentional model change, set `WRITE_HANDOVER_COEXISTENCE=1` in a separate checkout, then review the differences and repeat without the variable.

See the [isolated sender comparison](deadlines.md) for the first timed runs and missed targets.

## A continuation and a late write

[The radio page experiment](tests/frames/journey/inventory.rs) adds four directed messages to the single-entry controls above. The [independent fixture](tests/continuation.json) fetches position two of two, following the first position through two three-byte repeaters. Run `cargo test --locked -p meshkeep-handover --test frames inventory` and `python3 tools/crosscheck/handover.py`. Python independently opens the sealed text, checks the route, admission, counter, padding, request context and full digest and verifies the site signature.

| Kind | Raw bytes on first link | Contents after the common header |
| --- | ---: | --- |
| 9 · Continue | 79 | Return path, site generation, checked position, fixed snapshot boundary and admission tag |
| 10 · Inventory | 157 | Generation, checked position, boundary, explicit expiry prefix, presence byte, full object digest and site signature |
| 11 · Fetch | 107 | Return path, generation, position, full digest and admission tag |
| 12 · Object | 149 | Sealed object and admission tag |

An initial request omits the four-byte boundary. An empty page omits the 32-byte digest. Positions on air are limited to 32 bits and wider values fail conversion. The signed answer echoes a reader and request number. The position is the first one after both the checked and expired prefixes. Fetch requires the full digest at that position. The reader verifies the object against the signed digest before opening it. A different report with a valid admission tag fails. A failed fetch cannot establish expiry.

One control serialises two author streams through a single endpoint. A third write arrives while the reader is working through an inventory of two. A torn reader update keeps the first cursor. Completing the original inventory leaves the third report for a new request. A second control expires the report between list and fetch. A fresh signed inventory records the missed position. The depot and reader use reopened directories. The two sender models in this control are in memory.

Short messages have an explicit byte length and zero padding inside the sealed object. The additional fixtures assign one text per stream and sequence, using that pair as a public test nonce. The same reader role, keys, scope and path are supplied throughout. This is a capacity and correctness test with sequential transmissions. Concurrent service, unique credentials, safe allocation across device replacement, large cursors and real discovery still need tests.

See [sixteen readers on one last hop](sharing.md) for scheduled sharing, out-of-order caching and the remaining gaps under loss.

## What survives a companion disconnect?

The [reconnect test](tests/frames/journey/reconnect.rs) adds a companion client and a simulated radio at each end of the offer and signed reply. Only raw packets taken from the transmitting companion traverse the two model repeaters. The receiving station can act only on a log delivered to its client. The stations reopen their journals for each operation. The route for a directed retry is supplied by the test.

Run `cargo test --locked -p meshkeep-handover --test frames journey::reconnect::` on the host.

| First exchange | Stored at East | Author has proof | Attempts after recovery |
| --- | --- | --- | --- |
| Connected throughout | Yes | Yes | 1 |
| Cable lost before offer submission | No | No | 2 |
| East disconnected when offer arrived | No | No | 2 |
| East disconnected with the offer log unread | No | No | 2 |
| East disconnected before reply submission | Yes | No | 2 |
| Author disconnected when reply arrived | Yes | No | 2 |
| Author disconnected with the reply log unread | Yes | No | 2 |
| Author radio off when reply arrived | Yes | No | 2 |

The seven interrupted exchanges left byte-identical sender journals after the first attempt. A local cable error is a useful diagnostic. It does not supply a receipt. Reconnecting recovered no raw log, sent no frame and refunded no reservation. Only the scheduled retry spent again. On the clean model path that retry obtained proof in all seven cases. Where East already had a copy, the retry did not extend the storage term. All cases finished with one copy and the original.

A separate control disconnected the cable **after** each reservation but before raw submission. Seven such failures exhausted the allowance without sending a single packet. The host first issues a local device time query and discards the returned value. This checks the command path only. In the contrasting control, seven failed queries during a known outage spent zero attempts. Reconnecting at ten minutes allowed one successful attempt with the original deadline. Reconnecting at the search cutoff left the task held with zero attempts spent. A cable can still fail between a successful query and submission.

No channel slot was configured. The simulator drops unread raw logs on disconnect. The separate configured-slot tests above exercise queued messages. This experiment does not establish how a physical companion handles the new application type, other slot users, a full queue or a partial serial write. The 30-second simulation steps only flush events.

### Does the host need to read anyone else's messages?

In the [queue ownership control](tests/frames/journey/reconnect/queue.rs) the previous client leaves a full queue of 16 chat messages at each endpoint. Compare an unrelated channel key with reusing the same key for chat and offers. At each setting try the connected path, East away, East disconnecting with an unread log, and the author away during the reply. Include a duplicate chat log ahead of the exchange.

The host uses the raw logs and skips waiting notifications. It makes zero channel changes and zero queue reads, including on reconnect. The original client then checks the slot and drains its own queue. All eight runs ended with one site reservation and a signed confirmation. Six needed a scheduled directed retry over a supplied route.

| Existing chat slot | Chats left at author | Chats left at East | Additional entry at East |
| --- | ---: | ---: | --- |
| Different key | 16 | 16 | None |
| Same key | 16 | 15 | The cold offer |

Even with the host absent, the radio can independently queue a matching offer and evict chat. A dedicated handover key absent from the chat slots avoided that loss in this model. Draining a stranger's queue on reconnect would consume the next entry before learning its type. Do not use queue polling as a connection check.

Run `cargo test --locked -p meshkeep-handover --test frames reconnect::`. This control uses one client at a time and does not model concurrent ownership, radio contention with chat or shared private messages.

## Matching a site answer after both stations reopen

The [witnessed outbox](restore.md#saving-a-draft-before-encryption) can match a delayed response using its saved request. In the [exchange tests](tests/frames/journey/periods/outbox/exchange.rs), the sender saves a draft, reserves a nonce, seals it and commits the first attempt. A scoped offer crosses the simulated line. East stores the opaque object before signing. Withhold the answer from the outbox, reopen both stations and spend a directed attempt on a separately supplied route at 90 seconds. Then process the first answer followed by the second. Only packet bytes cross the simulated line.

For each combination of zero to two repeaters and one- to three-byte hashes, the author recovered the first request after the retry. Both replies qualified. All nine cases retained one stored object, the same conservative deadline and the original text. A later attempt was suppressed. The test also checks that a separately authorised reader can open the sealed bytes from a local snapshot. Reader discovery and fetching over the radio remain separate experiments.

The site can commit yet fail to return a result to its caller. In that case no response left the site. A directed retry after reopening recovered the existing commitment with 90 fewer seconds remaining. A second report at the full site received a signed refusal and its author kept the original. Other checks cover the wrong site key, incomplete packets, a changed signature, a changed object, an inconsistent local policy with the same short selector, and a membership change while an answer is in flight.

### Offline packet profile 2

This test uses the same packet sizes as the earlier offer and answer experiment. With two three-byte repeaters, a scoped offer grew from 153 to 159 bytes, a directed offer shrank from 156 to 150 bytes and a signed reply shrank from 141 to 135 bytes. The [recorded packets](tests/witnessed.json) contain the source and destination bytes for those three exchanges and the second signed reply. The [Python decoder](../../tools/crosscheck/witnessed.py) checks both ends, the sealed report, both request tokens, the route changes and both signatures.

- The 32-byte header carries profile 2, the first eight bytes of the verified membership decision digest in the scope field and the outbox's 12-byte request token. No decision file travels with a packet.
- Admission uses the first 16 bytes of HMAC-SHA-256 over the ASCII domain `handover-admit-signed-period/1`, a zero byte, the full decision digest, the eight-byte little-endian period and the offer fields. The test site maps stream 7 to member 10 and a single configured admission secret. The offer's object carries the same stream prefix. The site independently checks current membership, expiry and available space.
- The site signs the domain `handover-receipt-signed-period/1`, a zero byte, the complete reply fields, the full decision digest, the same period encoding and the full object digest. The sender uses the echoed token to find one saved binding under its current decision before checking the signature and fields. A short selector alone cannot authorise a report or satisfy a sender.

The signed policy is provisioned offline. Both stores and their witnesses are local files. All secrets are public fixture values. This test has one known author, supplied paths for retries, successful or explicitly interrupted writes and scripted timing. Deployment still needs safe provisioning, multiple author selection, independent recovery storage and a privacy review. No hardware or latency result follows.

```sh
cargo test --locked -p meshkeep-handover --test frames outbox::exchange::
python3 tools/crosscheck/witnessed.py
```

## A reader arrives after the author leaves

In the [single-report journey](tests/frames/journey/periods/outbox/exchange/recover.rs), East accepts the report and its signed answer reaches the author. Move the author's outbox and its separate record offline. Start a fresh simulated line and an empty reader with its own membership history and preconfigured key material. Only East's durable files carry the report into the second visit. The new reader has a separately supplied route.

1. The reader records a request serial before sending an inventory query. East checks the current decision and permission. It signs the inventory position, boundary and complete digest of the sealed object under the same decision.
2. The reader checks the site signature and echoed request, then records a gap at position one. The cursor remains zero. Reopen before fetching the missing object with a new serial.
3. East checks the decision, permission, position and digest again. The reader checks the response against the current request and signed digest, opens the report with the period key, and commits the text and cursor together. Reopen once more before checking the reader's history.

All nine combinations of zero to two repeaters and one- to three-byte hashes produced one copy of the original text and no remaining gap. A duplicate response could not insert another copy. The author's original was still available when inspected separately. The [independent Python fixture](../../tools/crosscheck/later_reader.py) builds the [reader packets](tests/later-reader.json) using the sealed bytes of the earlier witnessed offer. The Rust test compares all eight endpoint frames for the longest path.

| Two repeaters with three-byte hashes | Raw sent | Raw received |
| --- | ---: | ---: |
| Inventory request | 75 | 69 |
| Signed page | 157 | 151 |
| Fetch | 107 | 101 |
| Sealed report | 149 | 143 |

### What did the reader do after an interruption?

- A wrong site key and a page for a superseded request established no boundary. A valid page established a visible missing position. A superseded fetch response, a modified object with an updated reader tag and a wrong content key all left that position missing.
- An interruption after committing a fetch reservation returned no packet. The next request used serial three. Losing the return after committing verified data still left the text and cursor together after reopening.
- When the decision changed between listing and fetching, the site rejected the old request. Even though the reader remained a member, it could neither finish the old fetch under the new decision nor import an old response into the new context. The earlier gap remained visible.

This test covers exactly one report at position one. The reader checks one pinned decision, one configured author, one configured reader and one known site. The site has no content key. It receives an independent synthetic admission secret for the reader. The test does not establish discovery, catch-up beyond the first position, expiry handling, hardware durability, multi-member access selection or a deadline under competition. The existing multi-item inventory and group comparisons remain separate.

```sh
cargo test --locked -p meshkeep-handover --test frames outbox::exchange::recover::
python3 tools/crosscheck/later_reader.py
```
