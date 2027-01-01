# Two authors arrive while sixteen readers catch up

**The isolated confirmation result does not survive this workload.** Even without independent packet loss, two hidden stations and scheduled readers compete for a common repeater. A second reply alone does little for that case. Under loss the oldest-first reader has an additional problem. No reader saw either of the two new reports in any mixed run at 10% or 20% loss, even when both authors got proof.

## Experiment

The [scheduled control](sharing.md) starts with 16 complete reports at one site. The original authors have left. Readers use bounded sharing and can see checked items past gaps. Each reader pins its own signed boundary before reusing traffic. It works from the oldest position and asks for one refresh on its next turn after finishing. A new report on air cannot stand in for a checked page. There is no background announcement. The model allows all stations in the same period and uses a single admission role.

- At minute two, two more stations each submit one report. Neither can hear the other or the readers directly. All can hear the same first repeater. The site is two repeaters away. Compare readers only, authors only and both active. Keep all radios present so silent nodes and link order match.
- Compare immediate starts to independent delays of 0–30 seconds after the button press. The elapsed time includes this delay. Each author gets one flood and up to six subsequent directed attempts on an independently supplied path. Retries fall at multiples of 90 seconds from submission plus 0–10 seconds. Stop when a signed matching answer qualifies. A receiver must check the whole binding even after a short selector matches.
- The site permits 96 reader replies and 24 author replies in the hour, with the same 32 per path in ten minutes and 120 per site per hour. No borrowing. Each reader request permits one response, each author attempt up to two. A single admitted request can produce at most three response transmissions per answer including relays. The cap counters withheld no replies in these comparisons. Simulated writes always succeed, with a 100 ms local processing delay. The reader slots are coordinated, the writers are independent.
- Use the [same three reply policies](deadlines.md#can-the-depot-repair-the-return-path) of single, second signed encoding after 30 seconds and suppression of the second encoding if the site hears the relay. The fixed deadlines for these two-repeater cases are five minutes on clean links, ten at 10% loss and thirty at 20%. Score all submissions. Never pool these conditions or substitute eventual acceptance.

## Mixed results with spread starts

Each row covers 50 networks, 100 submissions and 800 readers. Site is the number of distinct new reports admitted. Timely counts qualifying responses recorded by the author. Pairs counts groups where both were timely. Old and new count readers with all 16 earlier reports and both new reports respectively. Air is mean summed seconds transmitting per network over an hour.

| Loss | Reply | Site | Timely | Pairs | Old | New | Air |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0% | Single | 99 | 85 | 36 | 745 | 539 | 631 |
| 0% | Second | 99 | 86 | 37 | 752 | 519 | 637 |
| 0% | Listen | 99 | 88 | 39 | 750 | 530 | 631 |
| 10% | Single | 94 | 84 | 36 | 0 | 0 | 531 |
| 10% | Second | 98 | 96 | 46 | 0 | 0 | 534 |
| 10% | Listen | 96 | 90 | 40 | 0 | 0 | 531 |
| 20% | Single | 92 | 69 | 24 | 0 | 0 | 421 |
| 20% | Second | 92 | 84 | 35 | 0 | 0 | 411 |
| 20% | Listen | 91 | 79 | 33 | 0 | 0 | 417 |

With spread starts, none of the mixed groups had both senders timely **and** all 16 readers recover the old and new reports. At 20% loss the second encoding gained 15 timely proofs over single replies but visible older reader/report pairs fell from 1,758 to 1,623. Readers on their own saw 2,204. Even with a perfect path to the new reports, a reader stuck at the beginning of a pinned snapshot may never ask for the newest items. Measure a way to obtain recent reports while keeping earlier gaps explicit.

## Does the relative timing matter?

With immediate starts and a single reply, the first clean comparison gave 98 timely confirmations with the authors alone and 61 with readers present. Spreading initial sends brought the mixed count to 85. The follow-up holds one reply fixed. Shift the reader schedule by 15 seconds, or separately widen the retry jitter to 0–30 seconds. Neither changes the button press or number of attempts.

| Fresh clean networks | Immediate, timely | Spread, timely | Spread, pairs | Spread, old | Spread, new | Spread, air |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Original | 63 | 80 | 32 | 748 | 539 | 639 |
| Shift reader slots | 73 | 93 | 45 | 767 | 552 | 615 |
| Wider retry jitter | 72 | 86 | 38 | 743 | 514 | 639 |

Shifting readers leaves the authors-only control unchanged. With spread starts the mixed gain was 0.26 timely authors per network (approximate paired 95% interval ±0.16). The wider retry gain was 0.12 (±0.18). The best of these fresh mixed counts still misses 99 of 100. Deployments cannot assume a shared timetable, a universal safe offset or these arrival patterns. The difference warrants testing contention directly. Selecting a default needs stronger evidence, actual device timings, ordinary traffic and agreed reader outcomes.

## Reproduce

[Simulator and assertions](tests/frames/journey/inventory/sharing/mixed.rs) · [1,950 original networks](tests/mixed.csv) · [1,200 timing comparisons](tests/timing.csv). Seeds 881000–881049, then 981000–981049 for the fresh timing comparison. The second file repeats 200 original single-reply cases. These are technical controls. The comparison script checks the overlap and reports the network as the unit of replication. Intervals use 2.010 times the standard error over the 50 paired differences. Paths that change traffic can consume different subsequent random draws. No hardware, release or numerical reader target is established.

```sh
out=$(mktemp -d)
for group in mixed timing
do
  HANDOVER_RESULTS="$out/$group.csv" cargo test --release --locked -p meshkeep-handover --test frames "${group}_matrix" -- --ignored
  cmp "crates/meshkeep-handover/tests/$group.csv" "$out/$group.csv"
done
python3 tools/crosscheck/mixed.py
```

The two raw SHA-256 values are `17e6d334718d57f49a8bd718400b947ee504114259350b29cf306d919343fde0` and `790a07b52293fca623f4e8113b3066bda4b2d7db682b364fb937aefedd7a0fa0`.
