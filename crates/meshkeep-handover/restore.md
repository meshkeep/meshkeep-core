# Can I trust an old station backup?

An author's valid backup still has the current administrator, member list and period. It was taken just before the first attempt. Restoring it and retrying produced the **identical first request**. Neither the file checksum nor a full replay of the [signed membership history](rotation.md) exposed the missing spend. The equivalent depot backup showed a free slot after the site had already promised it.

## A separate record of the latest state

The [host experiment](src/store/witnessed.rs) adds a second store called the witness. A station holds the actual state, a unique provisioning ID supplied by the test and a revision counter. The witness holds the trusted membership checkpoint and the SHA-256 digest of the entire expected station image. Every proposed transition checks both locked copies and the signed history, writes the expected digest durably, then commits the station image. Only a successful return may trigger an external effect. The transition itself must have no external side effects.

The order deliberately trades availability for detection. A missing record or disagreement blocks service. No automatic choice of the newer file or recreation of a missing witness is safe here. Read-only inspection can still recover the originals present in a readable station file and show recorded reservations or conflicting instructions. These observations cannot establish current capacity, remaining attempts or a current guarantee.

## What happened on restart

| Interrupted write | Reopened station | Effect returned before interruption |
| --- | --- | --- |
| Before replacing the witness | Previous revision, no attempt spent | None |
| Witness replaced, station still old | Review required | None |
| Station replaced after witness | One attempt spent, even with an interrupted return | None |

The tests exit a child process at four points in each file replacement. Two exits kept the prior state, four blocked service, and two kept the new spend. All eight retained the original. Six injected I/O interruptions check the same three outcomes. One-sided backup restoration was caught on reopening and during an already open session. A stale empty depot could not issue a second promise. Restoring the matching occupied image left the single slot full.

**Restoring both copies together repeated the request.** The two test directories sit on the same host. There is no independently protected witness in this setup. It assumes an honest writer, exclusive access, deterministic snapshots and correct directory selection. It cannot reconstruct data lost since the backup, protect against rewriting both files, settle an outstanding promise or prove physical storage behaviour. Never count the witness as a backup of the original. A real candidate needs independent retention, a recovery procedure for a mismatch and a fresh authorised stream if continuity is lost. The local walkthrough still uses the ordinary store.

## Repeat on a Linux development host

With Rust 1.93.1, run from the workspace root.

```sh
cargo test --locked -p meshkeep-handover --test handover rotation::recovery::
cargo test --locked -p meshkeep-handover --lib store::witnessed::
```

The [restore tests](tests/handover/rotation/recovery.rs) use synthetic data in fresh directories. The process exits are software tests. No physical power cut or radio is involved.

## Saving a draft before encryption

A station can lose power between choosing a nonce, encrypting a report and sending it. The [offline outbox](src/sender/outbox.rs) treats these as separate operations. The caller supplies a signed membership history with an independent trust pin, an operator-issued stream number and a content key for the exact policy decision. The two files start in new, private directories.

1. Save the text, button identifier, stream sequence, site, decision and original submission time. A repeated command with the same text and destination finds the same report. Conflicting reuse fails. An unsealed draft cannot be transmitted.
2. Check the clock, current permission and the grant's signed policy checkpoint. Commit the next nonce allocation to the station and witness **before encryption**. The caller owes no transmission for this step. If the allocation fails, the encryption operation is never reached.
3. Seal once using the library implementation of ChaCha20-Poly1305. Recheck the draft and policy before saving the result. If the allocation survived but the sealed bytes did not, spend a new nonce on recovery. If the sealed report survived, reuse those bytes.
4. Commit the next request identifier together with the attempt, route type and wait before returning an offer. Retrying a report changes its request identifier. A qualifying reply to an earlier attempt can still settle it. Every reply must match its own request. Receipt authentication is an injected result here.

The author keeps the original after a refusal, cancellation, policy change, clock failure or successful receipt. A removed author who rejoins cannot send an old draft under the new terms. Ordinary work resumes only on an eligible new report. A conflicting signed history freezes the outbox. Read-only recovery can still inspect the recorded text.

### What was interrupted

[Tests with real host files](tests/frames/journey/periods/outbox.rs) reopen the station at three operations. Each row includes six injected failures across the two file replacements. Every failed call withheld its proposed output. All 18 retained the original.

| Operation interrupted | Before witness replacement (2) | Disagreement (3) | Both commits present (1) |
| --- | --- | --- | --- |
| Allocate nonce | First nonce still available | Review | Burn first nonce, allocate second |
| Save encrypted bytes | First nonce already spent, allocate second | Review | Use saved bytes without sealing again |
| Reserve first offer | First request still available | Review | Honour wait, use second request |

Separate tests restore an older station or witness, including while the station is open. They also reopen after a receipt committed but the call reported failure. A matching receipt survived and suppressed further sends. The interruption tests simulate I/O failures. They do not measure the device's physical durability.

### Identifier and key assumptions

Use the existing 93-byte [period report](rotation.md#what-can-a-rejoining-reader-actually-open) with the actual saved creation time. Its 12-byte nonce is the four-byte stream number followed by an eight-byte seal counter, both big-endian. The 12-byte request token carries four little-endian expiry seconds as in the packet experiment, then the stream and a separate four-byte attempt counter, both big-endian. The host binding holds the token as 24 hexadecimal characters. These counters begin at one and run across tasks and membership periods. Both reject overflow. The draft is refused before acceptance if its expiry cannot fit. A [Python fixture](../../tools/crosscheck/outbox.py) and the Rust boundary test agree on the final allowed values.

**This requires unique stream provisioning.** The host layout has six decimal digits for a stream. A trusted operator must never assign the same number twice among writers sharing a key, including restored and replacement stations. The local incarnation ID alone cannot enforce this. Losing both current copies or rolling them back together remains outside the model. Stop and obtain a new authorised stream if continuity is lost. The visible prefix can link activity by one writer. A live design still needs provisioning, key distribution, privacy review, physical recovery and an independently retained witness. The grant's decision is checked, but the operator remains responsible for supplying its correct secret. No secret is saved by the outbox. Originals are readable in the local file. Protect that directory accordingly.

The packet matrices and walkthrough retain their previous inputs. A separate [packet exchange](frames.md#matching-a-site-answer-after-both-stations-reopen) carries the new request token and binds the full policy decision.

```sh
cargo test --locked -p meshkeep-handover --test frames periods::outbox::
cargo test --locked -p meshkeep-handover --lib sender::outbox::
python3 tools/crosscheck/outbox.py
```
