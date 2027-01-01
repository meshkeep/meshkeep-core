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
