# A packet link between isolated depots

[Experiment 4](https://github.com/meshkeep/meshkeep-spec/issues/375) runs the host test in [custody.rs](../../crates/meshkeep-host/tests/e2e/custody.rs) with the [DAPPS testbed](https://github.com/packet-net/dapps/tree/7b961d7a29110cbbcdd101e56937397b9bd9c604/src/dapps/dapps.core.tests/Integration). Two DAPPS processes use LinBPQ and net-sim's simulated AFSK 1200 channel. Two independent MeshCore simulations have separate clocks, separate file stores and a shared test channel. The only inter-site data the driver passes to the applications is the admitted record and a receipt. No real radios are involved.

## Run

Use Linux with Rust, Python 3, Docker, .NET 10 and a disposable DAPPS checkout. The DAPPS test harness starts containers and may download images. From the root of meshkeep-core run

```sh
work=$(mktemp -d)
git clone https://github.com/packet-net/dapps "$work/dapps"
git -C "$work/dapps" checkout --detach 7b961d7a29110cbbcdd101e56937397b9bd9c604
./spikes/disconnected/run.sh "$work/dapps"
```

The script builds the Rust driver and temporarily adds the C# test to the disposable checkout. The test's controller uses the existing REST API at both sites. Look for the output line beginning with `Record` and a passing test summary.

## What passes

1. After the sender sees Stored, power it down and reopen depot A. Send its canonical packet to the far application. DAPPS acceptance alone does not establish far custody.
2. Present the inbound record through B's normal admission path. Restart B after the write and withhold the application's acknowledgement to the local DAPPS queue. Check that the record survived, that the outstanding queue item retains its identity, and that processing it again leaves one record.
3. Send an explicit return message containing the packet's eight-byte content hash. Verify it at A. Check both application queues are empty after their local acknowledgements.
4. Stop both DAPPS processes before starting the late receiver. Assert one matching report in its live view and on disk.

## Results and limits

Two runs with the pinned checkout on 22 December 2026, one short synthetic report and an otherwise quiet pair of nodes.

| Run | Record | Receipt | Elapsed | Observed transmissions | Observed airtime |
| --- | --- | --- | --- | --- | --- |
| 1 | 67 B | 8 B | 11.26 s | 8 | 6.90 s |
| 2 | 67 B | 8 B | 11.08 s | 7 | 5.78 s |

Elapsed time covers submission through application acknowledgements. The optional net-sim event stream counts channel activity in that window and can miss events. The two local networks run on simulated time. Do not add their simulated durations to these wall-clock times or infer a field latency distribution.

The lost acknowledgement here is at the consumer boundary. The DAPPS queues remain running while the Rust depot is restarted. This does not simulate a power cut to either packet node or loss of the return message on air. An eight-byte correlation value on a controlled test link is insufficient as a production proof of custody. No new admission policy, durable return queue, automatic cross-network forwarding or routing protocol is specified.

The existing application API is enough to carry this exchange. Keep it optional and preserve DAPPS compatibility. A separate test would have to cover interruption between submitting the receipt and acknowledging the inbound queue, including expiry and another submission of the same logical message.
