# Sixteen readers on the same last hop

**Sharing completed all 16 histories on clean links. Under loss no reader completed a history in an hour.** Keeping later packets for a missing earlier position helped the average reader. With 20% loss every group still had at least one reader with no checked report at all.

This is a favourable scheduled control. Sixteen earlier authors have left. Each has one sealed report at the site. Sixteen readers cannot hear one another. Their common path goes through the same two model repeaters in both directions. All have the same period permission and pinned site. Only packets heard by a reader can feed that reader's state. Independent loss applies per link. No discovery, live senders, membership changes, expiry, competing chat, power failure or real radio is modelled.

## What was shared

Each reader must first receive its **own** signed answer establishing the generation and snapshot boundary. No other reader's packet can do this. Once established, a reader may check a signed page at its current position for that same inventory. Objects need the complete signed digest, admission and successful member opening. No author can claim confirmation from an overheard inventory.

- **Individual** uses only answers to that station's own requests. A list and a fetch per position for 16 readers and 16 reports require at least 512 site replies.
- **Shared** also uses other replies heard on the common last hop when they fill the next gap immediately.
- **Cached** keeps up to 16 later signed pages and 16 admitted objects in memory during this static visit. A mismatch leaves the gap. Progress counts only once every earlier position has been checked. No partial credit for data waiting in memory.

The simulator assigns 30-second slots in turn. One in five is kept idle for other work, leaving 96 opportunities per hour. Each slot allows one request and at most one site reply, at most six transmissions including relay forwards. The existing site limits of 32 replies per path per ten minutes and 120 per hour remain active. A finished station stays silent in its own slot. Receipt times include 100 ms each for site response and local processing. The slot plan assumes coordination the system does not yet provide.

On clean links, individual readers get three reports each. Sharing uses 16 initial page answers, one fetch for the first item and 15 further list and fetch pairs. All 16 readers finish with 47 replies. Summed radio transmit time falls from 686.6 to 331.7 seconds per group.

## Fresh seeds

Each row covers 50 groups, 800 readers and 12,800 possible reader/report pairs. The worst column averages the smallest checked history in each group. Wait is the mean time to the first checked record, charging an hour for every reader still waiting. Air is mean summed transmit seconds per network, including failed traffic.

| Link loss | Policy | Checked pairs | Read at least one | Finished | Worst of 16 | Wait (s) | Air (s) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0% | Individual | 2,400 | 800 | 0 | 3 | 881 | 687 |
| 0% | Shared or cached, each | 12,800 | 800 | 800 | 16 | 611 | 332 |
| 10% | Individual | 1,081 | 745 | 0 | 0.24 | 1,863 | 514 |
| 10% | Shared | 4,277 | 773 | 0 | 0.78 | 1,307 | 511 |
| 10% | Cached | 6,854 | 773 | 0 | 1.06 | 1,307 | 511 |
| 20% | Individual | 433 | 400 | 0 | 0 | 2,869 | 384 |
| 20% | Shared | 1,382 | 581 | 0 | 0 | 2,248 | 381 |
| 20% | Cached | 1,826 | 581 | 0 | 0 | 2,248 | 381 |

Against individual reads the cache added 115.46 checked pairs per group at 10% loss (approximate 95% paired interval ±5.25) and 27.86 at 20% (±2.94). Calculations pair by network seed. Changing transmissions can change the simulator's later loss draws. Lower airtime on poor paths includes requests lost before anyone could answer.

The result leaves two separate questions. Can more readers obtain their first signed answer in time? Can a reader show separately verified later items with a visible gap, while still keeping the checked cursor behind it? A live comparison must also account for author confirmations, unrelated traffic, the cost of scheduling and the least successful reader. No operating threshold or default is inferred here.

## Reproduce

The [test](tests/frames/journey/inventory/sharing.rs) uses seeds 681000–681049 and 781000–781049. The second batch was reserved for checking the cache comparison. Across the first batch the original individual and shared controls reproduced exactly after adding the cache. All 900 [per-network rows](tests/sharing.csv) include role counts and airtime, the number of readers with a signed boundary, summed capped wait in milliseconds and the last completion time if everyone finished.

```sh
cargo test --locked -p meshkeep-handover --test frames sharing
out=$(mktemp -d)
HANDOVER_RESULTS="$out/raw.csv" cargo test --release --locked -p meshkeep-handover --test frames shared_matrix -- --ignored
cmp crates/meshkeep-handover/tests/sharing.csv "$out/raw.csv"
python3 tools/crosscheck/sharing.py
```

Expected SHA-256 `3a6bfb59688ee3b0bae154a92e56f0cf010f9a0d328d11397fc210e9083f76c5`. The script checks the complete matrix and uses the sample standard deviation of the 50 differences with a 2.010 multiplier on the standard error.

## Showing a later report with a gap

Replaying the same cached traffic makes it possible to separate two things a reader cares about. A station may have verified report 2 while still missing report 1. It can show report 2 alongside an explicit gap. The checked cursor stays at zero. When report 1 arrives, the cursor covers both. If the depot explicitly expires both reports first, only report 1 counts as expired unread.

The second view has no input to the scheduler. It requires the reader's own signed boundary before using later signed pages, matching full digests and opened objects in that inventory. The [host tests](tests/handover/pages.rs) reopen after a failed write and check the exact positions, including expiry across an already saved record. An object without a page, a page without an object, a changed boundary or an earlier scope cannot fill a gap.

These are exploratory replays of the second batch above. No new independent sample was drawn.

| Loss | Contiguous pairs | Verified pairs visible | Readers seeing anything | Mean wait to see anything |
| --- | ---: | ---: | ---: | ---: |
| Clean | 12,800 | 12,800 | 800 of 800 | 611 s |
| 10% | 6,854 | 7,851 | 786 of 800 | 1,186 s |
| 20% | 1,826 | 2,119 | 618 of 800 | 2,125 s |

The 10% runs gained an average 19.94 reader/report pairs per group (approximate paired 95% interval ±2.28). At 20% the gain was 5.86 (±1.15). The earlier requests, traffic, checked cursors and whole-history results stayed unchanged. **No lossy history became complete.** No reader-facing wording or interface has been tested with people.

```sh
out=$(mktemp -d)
HANDOVER_RESULTS="$out/raw.csv" cargo test --release --locked -p meshkeep-handover --test frames visibility_matrix -- --ignored
cmp crates/meshkeep-handover/tests/visibility.csv "$out/raw.csv"
python3 tools/crosscheck/sharing.py
```

The [300 network comparisons](tests/visibility.csv) have SHA-256 `0e94c56e43a51e138c9173ef2117ced35617524a47207d2c0a56020021cb65b7`. Run the earlier sharing command too to check the original 900 traffic rows.

The [mixed comparison](mixed.md) adds two senders while these readers are catching up.
