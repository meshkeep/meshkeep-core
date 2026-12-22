# What happens when two hidden senders start together?

Reproduce [experiment 5](https://github.com/meshkeep/meshkeep-spec/issues/376) from the repository root. The tests use simulated radios.

```sh
cargo test --release --locked -p meshkeep-sim --test outbox interrupted_load -- --ignored --nocapture
cargo test --release --locked -p meshkeep-sim --test outbox simultaneous_recovery -- --ignored --nocapture
cargo test --release --locked -p meshkeep-sim --test timing a_partition_outlasts_depot_retention -- --nocapture
```

## Two reports

Use the same cold two-repeater path as the [deadline experiment](README.md). Alice and Bob each send one short report, can hear the shared repeater and cannot hear one another. There are 201 seeds per row. The cutoff for confirmation is 30 minutes after each submission. After the second deadline disconnect both senders, leaving the repeaters active. Give a late member a clean direct link to the depot for four hours. Check every previously confirmed ID appears, with no unexpected or duplicate IDs.

In the raw output, confirmed and recovered count individual reports. Both counts pairs recovered at the late station. Packets counts depot records at disconnection. Collisions counts failed receptions due to overlap at the shared repeater through disconnection, including control traffic. Airtime is mean transmit milliseconds per run through disconnection for each group. The late member's airtime covers only its four hours of catch-up, including idle traffic. Packets already in flight can finish after disconnection.

```text
loss=0 offset_ms=0 confirmed=0/402 recovered=0/402 both=0/201 packets=0 collisions=884 mean_ms senders=9470 repeaters=1141 depot=1150 late=958
loss=0 offset_ms=250 confirmed=0/402 recovered=0/402 both=0/201 packets=0 collisions=874 mean_ms senders=9475 repeaters=1141 depot=1150 late=958
loss=0 offset_ms=500 confirmed=0/402 recovered=0/402 both=0/201 packets=0 collisions=870 mean_ms senders=9478 repeaters=1144 depot=1150 late=958
loss=0 offset_ms=1000 confirmed=402/402 recovered=402/402 both=201/201 packets=402 collisions=472 mean_ms senders=4825 repeaters=13382 depot=4599 late=1481
loss=0 offset_ms=2000 confirmed=402/402 recovered=402/402 both=201/201 packets=402 collisions=574 mean_ms senders=5309 repeaters=14065 depot=5036 late=1479
loss=0 offset_ms=5000 confirmed=402/402 recovered=402/402 both=201/201 packets=402 collisions=651 mean_ms senders=5454 repeaters=13956 depot=4926 late=1481
loss=0 offset_ms=10000 confirmed=402/402 recovered=402/402 both=201/201 packets=402 collisions=584 mean_ms senders=5166 repeaters=13585 depot=4594 late=1479
loss=0.2 offset_ms=0 confirmed=27/402 recovered=47/402 both=10/201 packets=47 collisions=524 mean_ms senders=9852 repeaters=4449 depot=2084 late=1045
loss=0.2 offset_ms=250 confirmed=27/402 recovered=47/402 both=10/201 packets=47 collisions=522 mean_ms senders=9856 repeaters=4455 depot=2082 late=1045
loss=0.2 offset_ms=500 confirmed=27/402 recovered=47/402 both=10/201 packets=47 collisions=516 mean_ms senders=9873 repeaters=4486 depot=2098 late=1045
loss=0.2 offset_ms=1000 confirmed=148/402 recovered=216/402 both=74/201 packets=216 collisions=141 mean_ms senders=10101 repeaters=13201 depot=4409 late=1305
loss=0.2 offset_ms=2000 confirmed=144/402 recovered=205/402 both=66/201 packets=205 collisions=184 mean_ms senders=10251 repeaters=12746 depot=4306 late=1299
loss=0.2 offset_ms=5000 confirmed=142/402 recovered=220/402 both=69/201 packets=220 collisions=201 mean_ms senders=10435 repeaters=13613 depot=4559 late=1328
loss=0.2 offset_ms=10000 confirmed=150/402 recovered=234/402 both=81/201 packets=234 collisions=147 mean_ms senders=10425 repeaters=14143 depot=4706 late=1334
```

The second run keeps the senders connected for four hours. Count the initial transmissions that collide at the first repeater using their simulator transmission IDs. Measure both senders reaching Stored, with no late member in this run.

```text
loss=0 first_tx_collisions=402/402 both_by_30_40_60_240=[0, 182, 198, 201] median_pair_ms=Some(2124139) last_observed_pair_ms=Some(3736363)
loss=0.2 first_tx_collisions=256/402 both_by_30_40_60_240=[1, 4, 11, 89] median_pair_ms=None last_observed_pair_ms=Some(14088026)
```

With simultaneous sends and no random loss all 402 first transmissions collided. Neither report reached the depot by 30 minutes in any run. Both senders eventually got confirmation in all 201 runs when left on. Median time for the pair was 35 minutes 24 seconds. With 20% random loss, only 89 pairs had both confirmations after four hours. The last observed time excludes unfinished pairs.

At one second separation, both reports were confirmed within 30 minutes on all clean runs, but only 148 individual reports out of 402 met the cutoff at 20% loss. A fixed offset is a diagnostic control. Neither the collision model nor these two short reports establish a safe spacing on hardware.

## Retention

The returning member first receives sequence 0. It goes out of range for sequence 1 and a further 192 valid reports from other senders. To isolate eviction the test feeds their first floods into normal depot admission without sender retries. With five 4 KiB blocks and two reserved, 110 of the 194 records remain, starting at arrival index 85. The member cannot yet observe the missing final report. A later sequence 2 from the original sender exposes the gap, and the receiver shows sequence 2 once without inventing sequence 1. This demonstrates detection after subsequent evidence. It does not promise repair once the last copy is gone.

## Next measurement

Use two hidden senders, the same repeater and a logging depot. Sweep start offsets and compare the first hop, local commit and sender receipt timestamps with the simulated traces. Repeat with and without prior contact. Measure capture at unequal received levels. Retain the clean simultaneous case as a regression scenario for any proposed discovery or retry change.
