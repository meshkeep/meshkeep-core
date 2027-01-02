# When the offline administrator changes

A station follows the last decision it has verified. In the [S08 follow-up](tests/handover/rotation.rs), a successor removes the author while the author's station is away. The author spends a second attempt. East already knows about the removal and refuses it. A later invitation lets the author send a new report. The old report still needs review, its original is intact, and the two attempts remain spent. East keeps the earlier reservation but withholds it from the new period.

Run the host checks from the workspace root with Rust 1.93.1 and Python with cryptography 40 or later.

```sh
python3 tools/crosscheck/rotation.py
cargo test --locked -p meshkeep-handover --test handover rotation::
```

The [Python generator](../../tools/crosscheck/rotation.py) independently recreates the [synthetic files](tests/rotation.json) and the initial and final digests. The [Rust verifier](src/membership/signed.rs) consumes those files. All fixture keys are public examples.

## How two stations can both reach period nine

The original administrator and nominated successor can produce different, valid children of period eight while disconnected. Even the same member can belong to both. A bare period number cannot identify the decision. A station that knows only one child accepts work only under that child's digest. The host binds saved work, offers, responses, inventory requests, returned pages and local reading state to that digest. A receipt from the other branch cannot satisfy the sender. Seeing both decisions freezes activity and retains both files for review, even after the station has reached period ten. An unauthorised file cannot freeze the station.

The initial conversation ID and complete policy must arrive through an independent trust decision. The current administrator can keep the role or hand it to the nominated successor. That successor may also take over by signing a decision naming itself administrator. The new policy always names a separate successor. A retired administrator loses authority over later changes. Consecutive versions are required. Signing the same decision twice leaves its identity unchanged.

## Offline fixture format

This is a bounded file experiment. The packet experiments still use the original injected membership profile. They do not carry the new field or demonstrate its radio cost.

- A policy is the unsigned 64-bit big-endian version, 32-byte Ed25519 administrator and successor public keys, then zero to 64 distinct 32-byte member IDs in increasing byte order. The member and authority labels used by the model are lowercase SHA-256 hex strings of the respective IDs or keys.
- The initial digest is SHA-256 over the ASCII domain `meshkeep/host/root/1`, a zero byte, a 32-byte conversation ID and the initial policy.
- Each proposal consists of `meshkeep/host/change/1`, a zero byte, the preceding 32-byte digest and the next policy. The file appends the 32-byte issuer public key and its 64-byte Ed25519 signature of the proposal. The next digest is SHA-256 of the proposal alone. Two eligible issuers can therefore agree on an identical decision.
- A signed station rejects the test harness's caller-supplied authority names. Member authentication, content keys, key distribution and clock readings remain separate inputs. Keep these files private when working with actual membership data.

## What recovery proves

Use `Store::update_pinned` with an independently remembered minimum checkpoint for each signed station transition. It replays the signatures and compares the resulting decisions with the exact snapshot about to act. Plain `Store::open` and `update` remain available for inspection and the original harness. They provide no such protection. An interrupted change can leave the old or new decision on disk. Re-importing the same file is safe.

Restoring a complete older backup **with its old checkpoint** passes the consistency checks. A newer independent checkpoint catches that rollback. A membership checkpoint cannot detect lost attempts, reservations or reports within the same period, or a lost freeze recorded only on the restored station. The tests supply the checkpoint separately. They provide no durable external witness, revocation service, conflict resolution procedure, or power-loss qualification. A station that cannot establish current authority must stay out of service pending review.

## What can a rejoining reader actually open?

The [period experiment](tests/frames/journey/periods.rs) uses the signed decisions above. The operator supplies a separate synthetic content key for each period. One author submits a 32-byte UTF-8 report in each. East admits all three as opaque objects and returns only the current inventory. To test access independently of that filter, each reader also gets the bytes of **every** object. Keep every key previously received.

| Recipient | Period 8 | Period 9 | Period 10 |
| --- | --- | --- | --- |
| Removed at nine, rejoining at ten | Can still read | Cannot open | Can read |
| Continuing author | Can read | Can read | Can read |
| Joined at nine | Cannot open | Can read | Can read |

Supplying a previous key with the correct public context still fails on a later object. A failed opening leaves the reader's cursor and history unchanged. Even with the same test secret, the other period-nine decision fails to open the report. A frozen authority withholds further grants. It cannot revoke previously distributed copies.

Run the following commands from the workspace root.

```sh
python3 tools/crosscheck/rotation.py
cargo test --locked -p meshkeep-handover --test frames journey::periods::
```

Python and Rust independently produce the same [three sealed objects](tests/periods.json). The test reuses the original report layout with the relevant period in its 32-bit field. ChaCha20-Poly1305 associated data consists of the ASCII domain `meshkeep/host/report/1`, a zero byte and the 32-byte decision digest. Each object still occupies 93 bytes. Both ends already have the digest. This says nothing about the cost of selecting or agreeing that context over a radio.

This fixture assumes an honest operator with the latest decision, a fresh key and confidential delivery to a checked recipient. The keys and nonces in the files are public test constants. It does not distribute real credentials, ensure nonce uniqueness after a restore, authenticate one member to another or prevent copying by an authorised reader. No additional data goes into the original packet experiments.
