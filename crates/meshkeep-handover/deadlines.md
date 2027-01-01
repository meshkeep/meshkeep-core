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
- Isolation and a blocked return link keep the original and produce zero confirmations through three hours. The pre-routed cases stop after seven tries. **The cold-only control fails a separate check.** After its single flood the reference still shows unconfirmed at minute 40 and hour three. It needs a visible hold for exhausted search even with unused slots. The harness schedules work externally. It does not implement persistent scheduling or establish physical durability.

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
