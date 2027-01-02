# How often does the sender get proof?

**One isolated author, successful simulated writes, stock repeater model.** The first candidate misses the hardest sender objective even when the sender has a route. A cold start with no way to learn a route misses every lossy objective. Leaving the radio on for longer cannot help once the sender has run out of eligible actions.

Each cell gives timely proofs out of 2,001 submissions, first run / fresh seeds. The same six targets apply to each run separately. A proof needs the signed response, successful matching, enough remaining protection and the sender's own simulated commit before the deadline. Neither a site write nor a local send counts. The earlier event trial's Stored outcome is unavailable here.

| Repeaters | Loss per link | Required | Cold only | Cold then supplied route | Warm route throughout |
| ---: | ---: | --- | ---: | ---: | ---: |
| 0 | 0% | 1,981 by 5 min | 2,001 / 2,001 | 2,001 / 2,001 | 2,001 / 2,001 |
| 1 | 0% | 1,981 by 5 min | 2,001 / 2,001 | 2,001 / 2,001 | 2,001 / 2,001 |
| 2 | 0% | 1,981 by 5 min | 2,001 / 2,001 | 2,001 / 2,001 | 2,001 / 2,001 |
| 2 | 10% | 1,901 by 10 min | 1,035 / 1,044 | 1,990 / 1,989 | 1,990 / 1,989 |
| 1 | 20% | 1,901 by 15 min | 807 / 859 | 1,956 / 1,955 | 1,956 / 1,955 |
| 2 | 20% | 1,801 by 30 min | 502 / 526 | **1,785 / 1,765** | **1,785 / 1,765** |

On the last row of the second run the supplied route bought 1,239 extra confirmations and lost none relative to cold alone. The depot held 1,990 reports. Of those, 225 lacked proof at the sender. Only 11 never arrived. Aggregate transmit time across all radios rose from 5.36 to 17.57 seconds per submission. The 95% Wilson interval for timely proof with resupply was 86.72–89.55%. The point count determines the comparison.

A simple check explains the difficulty. With two repeaters a round trip needs six successful receptions. Under independent 20% loss the chance is 0.8⁶ per try. Seven independent tries give about 88.1% even without contention. Extending the wait alone leaves this probability unchanged. Try bounded reply alternatives and measure the cost to other stations before selecting a policy.

## Assumptions and gaps

- Start at submission. The author stays for the whole experiment. Charge 100 ms each for local save and reservation together, depot admission and sender recording. The clock is shared. These delays are assumptions. The [file tests](frames.md#one-file-backed-journey) cover actual host files separately.
- One 32-byte report per fresh network, UK narrow profile, three-byte hashes, identical loss probability in both directions. No background traffic, discovery, other clients or companion transport delay. A cold offer uses one scoped flood and the site replies along its reversed path. Cold alone cannot automatically repeat that flood. The supplied route is available independently by the first retry. Warm starts have it from the outset. Neither arm learns the route from the harness observing a site write.
- Each retry sends a fresh request for the same sealed object. At most seven author transmissions including the first, bounded by seven maximum-sized frames. Retry at multiples of 90 seconds plus 0–10 seconds of independently drawn jitter. Queue draining is checked between isolated attempts. The sender uses receive timestamps. All replies here arrived before the target or never arrived. No reader, return contact or automatic budget reset.
- Matched seeds share the simulator's link stream. Different activity can consume different draws. With no competition the warm and supplied variants got identical counts, with different timings and airtime. The [full table](deadlines.csv) gives gains and losses against cold by seed, Wilson limits in percent, the 95th percentile over **all** submissions (blank if unreachable) and summed packet counts and milliseconds per role. Intervals describe variation under the model only.
- Isolation and a blocked return link keep the original and produce zero confirmations through three hours. The pre-routed cases stop after seven tries. [The original cold-only control](https://github.com/meshkeep/meshkeep-core/blob/cf67ece95d4740784a8f4e7352cf85e490d2be9b/crates/meshkeep-handover/deadlines.md) still displayed unconfirmed at hour three. The [search stop](README.md#when-automatic-work-stops) now shows a hold from minute 33 even with unused slots. The original raw data only includes admissions, confirmations and traffic. Those observations are unchanged. The harness still chooses the schedule and provides any directed path.

## Reproduce

Run from the repository root on Linux with Rust 1.93.1 and Python 3. Use a new path for the raw CSV. The regular test runs the clean, fully isolated and blocked-return controls. The ignored optimised run covers seeds 381000–383000 and 481000–483000 inclusive, with the same settings in both batches.

```sh
cargo test --locked -p meshkeep-handover --test frames isolated_controls
out=$(mktemp -d)
HANDOVER_RESULTS="$out/raw.csv" cargo test --release --locked -p meshkeep-handover --test frames isolated_matrix -- --ignored
python3 tools/crosscheck/deadlines.py "$out/raw.csv" > "$out/summary.csv"
diff -u crates/meshkeep-handover/deadlines.csv "$out/summary.csv"
sha256sum "$out/raw.csv"
```

Expected 72,036 data rows and SHA-256 `338773afcd2a32462e4316118564d2f8efef1d3ef3cd6a392f97453f6f4b2e83`.

## Can the depot repair the return path?

**Yes in isolation, at a cost to the site.** We repeated the supplied-route case above with three alternatives. Every variant met the other five isolated targets in all three batches. The last row remains decisive. These are timely confirmations through two repeaters with 20% loss, target 1,801 of 2,001 by 30 minutes. Time columns are mean seconds transmitting per submission in the fresh batch, including unsuccessful work.

| Depot policy | First | Second | Fresh | Site alone | All radios combined |
| --- | ---: | ---: | ---: | ---: | ---: |
| Single reply | 1,785 | 1,765 | 1,742 | 2.40 | 18.23 |
| Identical repeat | 1,875 | 1,860 | 1,845 | 4.18 | 18.61 |
| Second signed encoding | 1,939 | 1,945 | 1,929 | 3.52 | 17.63 |
| Listen before second encoding | 1,894 | 1,891 | 1,879 | 2.79 | 17.17 |

A repeated packet can repair a loss on the first link. Once that repeater has forwarded it, its seen table blocks the same packet. The second encoding uses a different signed outcome code (3 instead of 1) for **the same commitment**. It changes the packet hash. The sender verifies both against the original request, counts at most one confirmation and ages each from the same request time. The reservation never moves.

The listening variant skips this second encoding if the depot heard the first reply forwarded with exactly the first path hash removed. That observation cannot prove delivery. A direct path has no repeater to overhear. On clean direct links this policy wasted 1.263 seconds per submission. On clean two-repeater links it matched the single reply at 8.496 seconds across radios, while always sending the second encoding used 12.515 seconds.

In the fresh hard case the second encoding gained 203 seeds and lost 16 against single replies. Its Wilson interval was 95.49–97.13%. Only this variant reached a finite 95th percentile over all submissions in this case (557.516 s). Listening gained 153 and lost 16. The shared random stream means changed transmissions can change later losses. Gains and losses compare whole runs with the same seed. They cannot identify individual packets that would otherwise have arrived.

The [complete results](replies.csv) include a third batch on 581000–583000. All 24,012 single-reply rows on the two earlier batches matched the original supplied-route observations. Each additional response is due 30 seconds after admission of that attempt, even if the sender already has proof. The comparison uses the existing rolling limits of 32 replies per path in ten minutes and 120 per site per hour. One isolated task can consume 14 site replies and up to 28 relay forwards for those replies. No competing work draws on that allowance here.

**No default selected.** The busiest site may have less capacity left for other authors and readers even when summed airtime falls. Repeat under concurrent load with explicit reader and ordinary traffic measurements. These results still depend on the supplied route, simulated commits and uninterrupted contact.

```sh
out=$(mktemp -d)
cargo test --locked -p meshkeep-handover --test frames reply_controls
HANDOVER_RESULTS="$out/raw.csv" cargo test --release --locked -p meshkeep-handover --test frames reply_matrix -- --ignored
python3 tools/crosscheck/deadlines.py --replies "$out/raw.csv" > "$out/summary.csv"
diff -u crates/meshkeep-handover/replies.csv "$out/summary.csv"
sha256sum "$out/raw.csv"
```

Expected 144,072 data rows and SHA-256 `72c5d0cf44252ee97a1ce85793305e08148439aa10c5d2354150a28b5cd448a8`.

See [the return comparison](returns.md) for the cost of saving one attempt and the conditions under which a restored link helps.

## Can one site announcement replace a supplied route?

**No for both loss conditions tested.** In a fresh batch with two repeaters and 20% independent link loss, reusing a route learned from East raised timely proofs from 485 to 1,145 out of 2,001 submissions. The target was 1,801. In 731 runs the sender received neither the announcement nor a qualifying answer. Even if every sender who heard the announcement had succeeded, holding the rest of those runs fixed gives only 1,270 successes. More retries on that same observation alone cannot close this gap.

### Experiment

Submit immediately, send one scoped offer, then listen. The site answers each accepted attempt once. Where enabled, the site also schedules exactly one [signed announcement](returns.md#learning-a-path-from-a-site-announcement) at a uniform millisecond offset from 0 through 599,999. The phase is independent of the sender. The announcement remains scheduled after a successful exchange. The author is in range throughout. Count that traffic and any contention it creates.

Use the three-byte hash width through two model repeaters, the same trusted clock and the successful 100 ms write assumptions above. Repeat the original seeds 481000–483000 and run fresh seeds 1581000–1583000. The scorer compares each old Cold and Supplied run with its isolated control, including airtime. All 12,006 matched.

- **Cold** has only the initial offer. **Supplied** has a known route for up to six subsequent directed sends. Neither has an announcement.
- **Once** allows a single directed retry after hearing and verifying the announcement. **Reuse** allows further ordinary retries while that same statement is fresh. Each time, verify the statement again at the current time and reverse the observed path. Neither gets a preloaded route.
- **Background** keeps the supplied route and adds the same scheduled announcement. This helps separate the cost of putting a packet on air from waiting for it to learn a route.

Keep the sender grid at multiples of 90 seconds from submission plus independent jitter of 0–10 seconds. Skip opportunities without a usable path. A later contact can use later grid positions while its age is below ten minutes. All cases stop at proof or seven total sends, including the flood. The [results](discovery.csv) include every valid submission. An admission at East by itself earns no sender credit.

### Fresh networks

Heard counts verified announcements even if proof arrived first. Retried counts senders who actually sent another offer. Late counts qualifying proofs after the deadline. Air is mean summed transmit seconds including the site and both repeaters. Deadlines are 5, 10 and 30 minutes respectively.

| Loss | Case | Heard | Retried | Admitted | Timely | Late | Air |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0% | Cold | — | 0 | 2,001 | 2,001 | 0 | 8.50 |
| 0% | Supplied | — | 0 | 2,001 | 2,001 | 0 | 8.50 |
| 0% | Once | 1,982 | 10 | 1,993 | 1,993 | 0 | 12.56 |
| 0% | Reuse | 1,982 | 10 | 1,993 | 1,993 | 0 | 12.56 |
| 0% | Background | 1,982 | 18 | 2,001 | 2,001 | 0 | 12.59 |
| 10% | Cold | — | 0 | 1,442 | 1,027 | 0 | 6.63 |
| 10% | Supplied | — | 974 | 2,000 | 1,987 | 0 | 12.59 |
| 10% | Once | 1,438 | 702 | 1,741 | 1,371 | 40 | 12.64 |
| 10% | Reuse | 1,438 | 702 | 1,841 | 1,565 | 148 | 14.50 |
| 10% | Background | 1,451 | 981 | 2,001 | 1,990 | 0 | 16.30 |
| 20% | Cold | — | 0 | 996 | 485 | 0 | 5.21 |
| 20% | Supplied | — | 1,516 | 1,990 | 1,777 | 0 | 17.86 |
| 20% | Once | 1,026 | 788 | 1,257 | 681 | 0 | 10.54 |
| 20% | Reuse | 1,026 | 788 | 1,516 | 1,145 | 0 | 15.09 |
| 20% | Background | 1,044 | 1,519 | 1,993 | 1,758 | 0 | 21.28 |

At 10% loss Reuse gained two timely proofs and lost 427 relative to Background on paired seeds. Its 1,565 successes missed the required 1,901. At 20% it gained 37 and lost 650. Even Background missed the target there. A different send pattern changes which losses occur. Do not attribute every changed outcome to a particular collision. Reuse also missed both lossy targets in the earlier batch (1,573 and 1,149). The fresh Wilson 95% interval for timely Reuse at 20% was 55.04–59.37%.

These runs start every author before the one scheduled transmission. They leave disconnected arrivals, competing groups, repeated announcements and their shared budget open. They establish no live route availability or safe background rate.

### Reproduce discovery costs

Use an empty output directory and Rust 1.93.1. The comparison requires the isolated raw controls.

```sh
out=$(mktemp -d)
for t in isolated discovery
do
  HANDOVER_RESULTS="$out/$t.csv" cargo test --release --locked -p meshkeep-handover --test frames "${t}_matrix" -- --ignored
done
python3 tools/crosscheck/discovery.py "$out/discovery.csv" "$out/isolated.csv" > "$out/summary.csv"
cmp crates/meshkeep-handover/discovery.csv "$out/summary.csv"
python3 tools/crosscheck/discovery.py
```

The discovery table has 60,030 data rows and SHA-256 `b0700de4e746afae6d0e14d7f3eb1764488d1982009db2e00b86acc06c702bb9`. The isolated table has the hash given above. Without raw tables the scorer checks only the committed summary.
