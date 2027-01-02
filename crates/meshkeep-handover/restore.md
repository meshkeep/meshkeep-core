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
