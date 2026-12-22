# First local receipt

[Experiment 3](https://github.com/meshkeep/meshkeep-spec/issues/374) asks whether one early directed resend is enough. It helps when the route is already known. It leaves the cold results unchanged and misses every lossy deadline. Keep the current production behaviour while testing discovery and return traffic separately.

## Reproduce

Run in a clean disposable worktree at the commit containing this directory. The patch is a simulator experiment only. It adds a volatile flag, never persisted, for one short report and no restarts.

```sh
cargo test --release --locked -p meshkeep-sim --test outbox confirmation_deadlines -- --ignored --nocapture
git apply spikes/confirmation/directed.patch
cargo test --release --locked -p meshkeep-sim --test outbox confirmation_deadlines -- --ignored --nocapture
git apply -R spikes/confirmation/directed.patch
```

The first run produces [the baseline](deadlines.csv). The [second run](directed.csv) reuses the last attempt once along the first usable path before a custody check. Normal checks resume after the deposit wait. This tests only early resupply. There is no new receipt format, route hint, change to depot announcements or change to retries at subsequent checks.

## Method

Send one short report with the simulator's existing outbox fixture, UK narrow settings, provisioned area paths and independent loss in each direction. Use seeds 0 through 2000 inclusive per row. Cold starts send five seconds after startup. Warm starts first let the peers exchange idle traffic on clean links in 31-minute intervals until Alice has learned a path and epoch. Then apply the stated loss on every link before submitting the report. Warm-up time and airtime are excluded. This is a control for prior contact, with a different simulation history from a cold start.

The CSV counts runs where Alice has observed a path, the depot has at least one packet for the report, and Alice has seen Stored by the deadline. The next two columns count unconfirmed runs where the report is held and where no path was observed. They can overlap. Path and first store are sampled once a second. The first Stored event is rounded up to whole seconds. A warm route already present at the first sample reads 1. The medians include every run, with a dash if the median is beyond the deadline. Airtime is mean milliseconds per run to the deadline, truncated, with both repeaters combined. The unreachable control also checks that Alice is Held at 40 minutes and adds no transmit airtime in the following hour.

## Results

Host mode, number confirmed out of 2,001 by each deadline. The other mode reports when the radio transmits. Both are simulations.

| Repeaters | Loss | Deadline | Target | Cold, either strategy | Warm, current | Warm, early resend |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | 0% | 5 min | 99% | 2,001 | 2,001 | 2,001 |
| 1 | 0% | 5 min | 99% | 1,997 | 2,001 | 2,001 |
| 2 | 0% | 5 min | 99% | 1,997 | 2,001 | 2,001 |
| 2 | 10% | 10 min | 95% | 1,346 | 1,645 | 1,706 |
| 1 | 20% | 15 min | 95% | 1,087 | 1,515 | 1,582 |
| 2 | 20% | 30 min | 90% | 741 | 1,178 | 1,261 |

At two repeaters and 20% loss from cold, 1,058 depots held the report at 30 minutes. Of the 1,260 unconfirmed senders, 317 had a stored copy and 719 had no observed path. Median time to the first observed path was 1,799 seconds. Even with a warm route and early resend, only 1,546 depots held the report by the deadline. Perfect return receipts alone could not reach the 1,801 confirmations required.

The warm early resend costs the sender 5.034 seconds of airtime on average at that operating point, up from 4.870. Combined repeater airtime falls from 12.864 to 12.392 seconds. Measure both budgets before adopting a change. The results say nothing about receiver catch-up under load or human acknowledgement.
