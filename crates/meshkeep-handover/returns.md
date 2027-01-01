# Is it worth saving one attempt for a return?

**Only if the station learns something in time.** With a newly supplied route after 15 minutes the sender could spend a reserved attempt and get proof. After 45 minutes the original 33-minute automatic search had ended. Quiet restoration alone did nothing in either case. These are conditional controls. They establish no discovery rate.

## Isolation and return

[Directory and radio tests](tests/frames/journey/returns.rs) use one author, a blocked direct link, one initial flood, a fixed 90-second grid, no background announcements and the previous four control seeds (5569794815874301953 through 5569794815874301956). A supplied path is available for ordinary retries in the last two rows. These are deliberate failure cases. Seed repetitions with fully blocked or clean links carry no statistical weight.

| Author policy | Packets in three hours of isolation | Author transmit time | Fresh route at 15 min | Fresh route at 45 min |
| --- | ---: | ---: | --- | --- |
| Flood only until a route appears | 1 | 1.460 s | 8/8 | 0/8 |
| Spend all seven while searching | 7 | 9.824 s | 0/8 | 0/8 |
| Keep the seventh for a new contact | 6 | 8.430 s | 8/8 | 0/8 |

Across 60 uninterrupted or periodically reopened cases the remaining budget, original text, recorded responses, sender display, actual radio counts and empty site were checked each minute. Reopen the sender every 1, 5, 15 or 45 minutes through hour two, or leave it running. Observe another hour. Each was held by minute 33. Reopening the store is a host test. Nothing here simulates failure of the storage medium.

For the 96 separate return cases, each table cell includes a running and a reopened sender for each seed. The other 48 cases restore only the radio link and all stay unconfirmed or held, with zero new sends. All 16 successful cases verify and save the reply and let a fresh reader recover the report with the sender directory offline. The reader uses the separate clean two-repeater fixture. The 30-second queue drains are scripted and do not measure latency. A separate interrupted contact update spends the reservation without a transmission. An older or repeated observation cannot spend it again.

A fresh observation is an injected, authorised route with the current site generation and a monotonic serial. Neither the radio state nor an inspection of the depot supplies it. A real implementation needs a trustworthy source, expiry and a cost for discovering such a route. Queued work must remain held across changed terms. No automatic extension at minute 45 is implied.

## Cost when the return never comes

Repeat the [reply comparison](deadlines.md#can-the-depot-repair-the-return-path) with six ordinary attempts and a seventh that requires a new observation. There is no such observation in this workload. The air interface, spacing, ordinary route and seeds are unchanged. In the 144,072 paired cases, 3,016 previously reached the seventh attempt. The rest produced identical observations. No confirmation was gained by stopping earlier.

| Two repeaters with 20% loss | First batch | Second batch | Fresh batch | Fresh confirmations lost vs seven |
| --- | ---: | ---: | ---: | ---: |
| Single reply | 1,689 | 1,679 | 1,657 | 85 |
| Identical repeat | 1,820 | 1,795 | 1,779 | 66 |
| Second signed encoding | 1,903 | 1,907 | 1,887 | 42 |
| Listen before second encoding | 1,830 | 1,830 | 1,818 | 61 |

The target stays at 1,801 of 2,001. Listening clears it on fresh seeds by 17, with a 95% Wilson interval of 89.51–92.04%. The identical repeat misses twice. All other isolated rows clear their counts. The [full table](reserved.csv) compares each reply policy to a single reply with the same six ordinary attempts. The last column above instead compares each policy to itself with seven attempts.

Keep both the cost of a withheld attempt and the cost to readers in view. A clean return with an injected route alone cannot justify a default. A station with no usable route also needs a discovery opportunity that works before its search ends.

## Reproduce

From the root on Linux with Rust 1.93.1 and Python 3.10 or later, use a new output directory.

```sh
cargo test --locked -p meshkeep-handover --test frames returns
out=$(mktemp -d)
HANDOVER_RESULTS="$out/raw.csv" cargo test --release --locked -p meshkeep-handover --test frames reserve_matrix -- --ignored
python3 tools/crosscheck/deadlines.py --replies "$out/raw.csv" > "$out/summary.csv"
diff -u crates/meshkeep-handover/reserved.csv "$out/summary.csv"
sha256sum "$out/raw.csv"
```

Expected SHA-256 `098464ba350641dd95ffde8c5eae732daee051d02d29a0cee2054fb32e3b4fa0`.
