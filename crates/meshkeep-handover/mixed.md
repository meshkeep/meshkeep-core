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

## Can readers see new reports sooner?

**Request order makes a substantial difference, even with the same number of opportunities.** Readers cannot know in advance how many new reports will arrive. Each gets its own signed boundary and can ask for positions within it. A reader whose boundary predates the new reports must still finish that inventory and refresh to learn about them. No reader can skip an unchecked position when advancing its cursor.

Compare the first gap (**Oldest**) with preferring missing items from the last two positions of the current inventory (**Recent**). **Alternate** gives these recent positions every other opportunity after the initial list, starting with a recent turn. When no recent item is missing, all variants return to the first gap. A fourth strategy (**FirstRead**) works on the oldest gap until one verified report is visible and then uses Recent. This allows a reader to use the digest in its first answer immediately. Responses to other readers may still fill gaps through the existing cache.

The first comparison used spread starts, the original retry and reader timing and both single and second signed replies. On 1081000–1081049 at 10% loss with the second encoding, Recent changed the number of readers seeing both new reports from zero to 514 of 800. It also increased the capped mean wait for the first report from 1,269 to 1,479 seconds. That tradeoff motivated the FirstRead comparison.

### Separate check on 1181000–1181049

Each row below uses the second signed encoding, 50 groups and 800 readers. The timely column counts submissions out of 100. Earlier pairs counts distinct verified earlier reports per reader summed over the groups, out of 12,800. Wait is the mean time in seconds to the first verified report, charging a full hour for an empty history. The readers cannot use an author offer as inventory evidence.

| Loss | Order | Timely | Readers seeing both new reports | Earlier pairs | Wait (s) |
| --- | --- | ---: | ---: | ---: | ---: |
| 0% | Oldest | 94 | 527 | 12,663 | 640 |
| 0% | Recent | 94 | 518 | 12,592 | 789 |
| 0% | Alternate | 94 | 517 | 12,595 | 789 |
| 0% | FirstRead | 94 | 518 | 12,603 | 638 |
| 10% | Oldest | 95 | 0 | 6,048 | 1,169 |
| 10% | Recent | 96 | 536 | 4,649 | 1,396 |
| 10% | Alternate | 96 | 497 | 4,821 | 1,345 |
| 10% | FirstRead | 95 | 526 | 4,654 | 1,188 |
| 20% | Oldest | 79 | 0 | 1,905 | 2,151 |
| 20% | Recent | 80 | 319 | 985 | 2,540 |
| 20% | Alternate | 80 | 165 | 1,222 | 2,335 |
| 20% | FirstRead | 79 | 308 | 1,028 | 2,158 |

Against Oldest, FirstRead added 10.52 readers seeing both new reports per group at 10% loss (approximate paired 95% interval ±0.83). At 20% it added 6.16 (±0.88). At that higher loss every group using FirstRead had at least one reader missing **all** earlier history. Even the direction of the tradeoff depends on load. On clean links Oldest had more readers seeing both new reports. No group in the table had both authors timely and every reader recover all earlier and both new reports. These observations leave service priorities open.

The [first order comparison](tests/orders.csv) contains 1,800 groups, including 300 overlapping mixed controls. The [first-read comparison](tests/first-read.csv) contains 2,400, including 900 overlapping order controls. The script checks those matches and prints both reply policies, including worst reader, whole-group outcome, airtime and paired differences.

```sh
out=$(mktemp -d)
HANDOVER_RESULTS="$out/orders.csv" cargo test --release --locked -p meshkeep-handover --test frames order_matrix -- --ignored
HANDOVER_RESULTS="$out/first-read.csv" cargo test --release --locked -p meshkeep-handover --test frames first_read_matrix -- --ignored
cmp crates/meshkeep-handover/tests/orders.csv "$out/orders.csv"
cmp crates/meshkeep-handover/tests/first-read.csv "$out/first-read.csv"
python3 tools/crosscheck/mixed.py
```

Expected SHA-256 values are `41cbcdfb188d294d1febab7c82931210ea62f88f32ce33002278818293c62cc6` and `d375c65796fbfd28f9baa38fab788c1472d22c0903a586cc5c694eb84d9e28bf`.

## What changes without assigned reader slots?

The first trials gave each reader a separate turn. In [this comparison](tests/independent.csv) each still gets six opportunities, one every ten minutes. All begin at the same time. Within each interval the original 16 slots start between zero and 540 seconds, with a mean of 270 seconds. **FixedPhase** gives each reader an independent uniform delay in that same range and repeats it. **Redraw** uses exactly the same first delay and draws independently for later intervals. The shared ten-minute intervals are still a simplifying assumption. The same 16 readers participate throughout. Waves of new arrivals need a separate test.

Keep both hidden authors, spread starts, retry times, supplied routes and reply budgets unchanged. Compare Single and Second replies, each with Oldest and FirstRead. For each loss and policy combination run 50 paired networks on seeds 1181000–1181049 and repeat on fresh seeds 1281000–1281049. All 600 overlapping coordinated runs reproduced their earlier results.

### Fresh groups with Second and FirstRead

Each row covers 100 submissions and 800 readers. Timely uses five, ten and thirty minutes respectively. Old counts readers with all 16 earlier reports. Both counts readers with both new reports. Worst is the mean number of earlier items held by the least complete reader per group. Wait is mean seconds to a first verified item, capped at one hour. Collisions are mean failed receptions recorded as collisions at the first repeater. Air sums seconds transmitting across all stations per group.

| Loss | Reader timing | Timely | Old | Both | Worst | Wait | Collisions | Air |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0% | Original | 89 | 749 | 512 | 13.68 | 645 | 3.38 | 631 |
| 0% | FixedPhase | 97 | 424 | 454 | 1.84 | 1,112 | 24.86 | 578 |
| 0% | Redraw | 97 | 419 | 575 | 6.68 | 853 | 26.88 | 587 |
| 10% | Original | 98 | 0 | 518 | 1.64 | 1,248 | 3.96 | 535 |
| 10% | FixedPhase | 100 | 0 | 470 | 0.34 | 1,556 | 17.54 | 475 |
| 10% | Redraw | 100 | 0 | 508 | 0.82 | 1,448 | 18.70 | 476 |
| 20% | Original | 87 | 0 | 243 | 0.00 | 2,245 | 2.98 | 406 |
| 20% | FixedPhase | 93 | 0 | 180 | 0.00 | 2,495 | 11.96 | 379 |
| 20% | Redraw | 94 | 0 | 209 | 0.00 | 2,413 | 12.54 | 384 |

The clean Redraw case missed the 99/100 sender target despite hitting 100/100 in the earlier batch. At 20% loss Redraw reached 94/100 in both batches. In the fresh comparison the difference from Original was +0.14 timely submissions per group with an approximate paired 95% interval of ±0.17. That interval includes zero. Earlier items visible at 20% fell from 942 to 686 of 12,800 possible reader/report pairs. No reader finished the earlier history in any fresh group with loss, across all tested orders and reply policies. No row in the table achieved both timely authors together with every reader seeing all old and new reports in even one group.

Less airtime can coincide with less useful work. The independent timings increased collisions and left some readers far behind. The site withheld no replies under the configured caps in these fresh cases. This comparison does not select a timing policy or establish a reader threshold.

### Reproduce the timing comparison

From the workspace root with Rust 1.93.1, use a new output path.

```sh
out=$(mktemp -d)
HANDOVER_RESULTS="$out/independent.csv" cargo test --release --locked -p meshkeep-handover --test frames independent_matrix -- --ignored
cmp crates/meshkeep-handover/tests/independent.csv "$out/independent.csv"
python3 tools/crosscheck/mixed.py
```

Expected SHA-256 is `d3c5f8835dc15972fa903f9eb0bcb41454a667d3e65dcdbe1e58057709296365`. The scorer verifies row order, overlapping cases and transmission budgets. It prints differences against Original with networks as the paired units.

## Six pairs over half an hour

Does the improvement for two authors last when more arrive? Keep FirstRead, Redraw, the same 16 earlier reports and 16 readers for one hour. Use spread starts, supplied routes through two repeaters and the same limits on attempts and site replies. Each new author uses a distinct stream under the same test permission. All originals stay with their authors. A signed answer stops that author. No one leaves radio range. The site has space for every submission.

The [raw observations](tests/waves.csv) cover two batches of 50 networks per condition, seeds 1281000–1281049 and 1381000–1381049. Both repeats the previous two-author topology and reproduces all 300 overlapping controls. Solo, Pair and SixPairs have twelve potential author radios, including silent stations. Changing topology can change the simulated losses for a given seed. Compare these three loads to one another. The first submission or pair starts at minute two. In SixPairs, five more pairs start at minutes 7, 12, 17, 22 and 27. Each deadline runs from that author's submission, including the initial delay.

### Fresh groups

Timely counts signed confirmations by five, ten or thirty minutes at 0%, 10% or 20% loss respectively. Solo and Pair show timely submissions under those lighter loads. The remaining columns describe SixPairs. Stored counts distinct reports admitted at the site. Last is a subset of Later. Replies counts author answers sent by sites out of 1,200 available. Held counts author answers denied by the limits.

| Loss | Policy | Solo /50 | Pair /100 | Stored /600 | Timely /600 | First /100 | Later /500 | Last /100 | Replies | Held |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0% | Single | 49 | 96 | 599 | 558 | 96 | 462 | 93 | 719 | 0 |
| 0% | Second | 50 | 100 | 600 | 570 | 100 | 470 | 78 | 1,200 | 98 |
| 10% | Single | 50 | 96 | 597 | 552 | 92 | 460 | 90 | 892 | 3 |
| 10% | Second | 50 | 98 | 596 | 504 | 98 | 406 | 33 | 1,198 | 253 |
| 20% | Single | 47 | 72 | 577 | 433 | 72 | 361 | 65 | 960 | 1 |
| 20% | Second | 49 | 88 | 572 | 384 | 82 | 302 | 14 | 1,198 | 310 |

A second encoding after 30 seconds helped the first pair in these samples. Under loss, later pairs paid for it. For the ten later submissions per network the mean change with Second was −1.08 ± 0.50 at 10% loss and −1.18 ± 0.68 at 20% loss (approximate paired 95% intervals). In the earlier batch the last pair fell from 94 to 29 at 10% and from 68 to 12 at 20%. The additional traffic can change contention as well as exhaust the allowance. The counts alone cannot separate these effects.

Neither policy met the full sender target for SixPairs in the fresh batch in any condition. No reader recovered all twelve reports in either batch. At 20% loss only 91 of the 8,000 possible later report and reader combinations were visible with each policy in the fresh batch. Even on clean links just 32 of 800 readers finished the earlier history with Single and nine with Second. No network achieved timely answers for everyone and complete history at every reader. These runs use a host model with known routes, independent link losses and successful writes.

### Reproduce the submission comparison

```sh
out=$(mktemp -d)
HANDOVER_RESULTS="$out/waves.csv" cargo test --release --locked -p meshkeep-handover --test frames waves_matrix -- --ignored
cmp crates/meshkeep-handover/tests/waves.csv "$out/waves.csv"
python3 tools/crosscheck/waves.py
```

Expected SHA-256 is `33eb6adfafaa33856a75465529c2bd3376b9b0a3d566b235398f19d7d15f30bb`. Each report has a stored flag, elapsed confirmation time in milliseconds (empty if unconfirmed) and reader count. All three are empty for idle stations. The scorer also prints the totals by pair in arrival order, collisions, airtime, capped wait and worst reader.

## Can the site protect later answers?

[Repeat the six-pair comparison](tests/allowance.csv) with the same 24 author answers in one hour. **Listen** skips the second encoding if the site hears the first answer forwarded with the expected path change. This observation says nothing about further hops or acceptance by the sender. **Limited** allows six second encodings over the hour, leaving at least 18 slots for ordinary answers to initial submissions or retries. The first six repeats can all go to early arrivals. Both policies still enforce the shared path and site limits. Neither needs the experiment's list of future arrivals.

All 300 overlapping Single and Second controls on seeds 1381000–1381049 matched the earlier observations. Here are the fresh seeds 1481000–1481049. Each row covers 50 whole networks. Last is included in Later. Sent splits ordinary and repeat transmissions, Denied splits the corresponding refusals at the existing limits. Skip counts repeats suppressed by the new policy before asking for a slot. Air is mean total transmit seconds per network including relays.

| Loss | Policy | Timely /600 | First /100 | Later /500 | Last /100 | Sent | Denied | Skip | Air |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0% | Single | 571 | 92 | 479 | 96 | 722 + 0 | 0 + 0 | 0 | 679.5 |
| 0% | Second | 571 | 99 | 472 | 81 | 604 + 594 | 96 + 10 | 0 | 702.9 |
| 0% | Listen | 583 | 97 | 486 | 96 | 666 + 55 | 0 + 0 | 611 | 669.3 |
| 0% | Limited | 580 | 99 | 481 | 96 | 671 + 300 | 0 + 0 | 371 | 689.1 |
| 10% | Single | 549 | 87 | 462 | 89 | 905 + 0 | 0 + 0 | 0 | 606.6 |
| 10% | Second | 521 | 98 | 423 | 46 | 607 + 593 | 178 + 14 | 0 | 606.1 |
| 10% | Listen | 569 | 95 | 474 | 92 | 778 + 199 | 24 + 0 | 579 | 595.2 |
| 10% | Limited | 550 | 98 | 452 | 89 | 795 + 300 | 20 + 0 | 495 | 602.8 |
| 20% | Single | 418 | 75 | 343 | 68 | 967 + 0 | 4 + 0 | 0 | 543.0 |
| 20% | Second | 393 | 87 | 306 | 19 | 604 + 592 | 297 + 12 | 0 | 554.9 |
| 20% | Listen | 436 | 82 | 354 | 56 | 795 + 325 | 90 + 15 | 455 | 543.4 |
| 20% | Limited | 451 | 86 | 365 | 55 | 821 + 300 | 54 + 0 | 521 | 551.8 |

Both changes reduced ordinary denials compared with Second. At 20% loss, Single still gave the final pair the most timely confirmations in both batches. Against Single, Limited gained 33 timely confirmations overall in the fresh batch but lost 11 in the first. The fresh mean gains per network were +0.66 ± 0.67 with Limited and +0.36 ± 0.57 with Listen (approximate paired 95% intervals). Both intervals include zero.

**Keep the gate open.** The required counts are 594, 570 and 540 respectively. Listen reached 574 at 10% in the first batch and missed by one in the fresh batch. No policy reached any of the three targets in the fresh batch. No reader in either batch finished all twelve reports. In the fresh 20% runs readers saw only 69, 77, 62 and 81 of 8,000 possible later items in table order. Changing the return traffic alone has left a large gap in catch-up.

### Reproduce the reply limits comparison

```sh
out=$(mktemp -d)
HANDOVER_RESULTS="$out/allowance.csv" cargo test --release --locked -p meshkeep-handover --test frames allowance_matrix -- --ignored
cmp crates/meshkeep-handover/tests/allowance.csv "$out/allowance.csv"
python3 tools/crosscheck/allowance.py
```

Expected SHA-256 is `932288757b04b49ba642e7eec192966a3c4cba3a530805c515faa7226d45758b`. For every policy that schedules repeats, each ordinary reply sent gives exactly one repeat sent, skipped or denied. The scorer checks this per network and reports paired differences against Single.
