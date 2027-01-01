"""Validate and score the frozen one-hour, sixteen-reader controls."""
import csv
from pathlib import Path
from statistics import mean, stdev

FILE = Path(__file__).resolve().parents[2] / "crates/meshkeep-handover/tests/sharing.csv"
MODES = ("Individual", "Shared", "Cached")


def check(r):
    if not (0 <= r["complete"] <= r["useful"] <= r["anchored"] <= 16
            and 0 <= r["worst"] <= 16
            and 16 * r["worst"] <= r["copies"] <= 16 * r["useful"]
            and 16 * r["complete"] + (r["useful"] - r["complete"]) <= r["copies"]
            and r["copies"] <= 16 * r["complete"] + 15 * (r["useful"] - r["complete"])
            and (r["complete"] == 16) == (r["all_at"] > 0)
            and (16 - r["useful"]) * 3600000 <= r["first_capped_ms"] <= 16 * 3600000
            and 0 <= r["site_tx"] <= r["reader_tx"] <= 96
            and 0 <= r["relay_tx"] <= 2 * (r["reader_tx"] + r["site_tx"])
            and all(0 <= r[name + "_ms"] <= 3600000 for name in ("reader", "relay", "site"))):
        raise ValueError(r)


def read():
    trials = {}
    with FILE.open(encoding="utf8", newline="") as f:
        for row in csv.DictReader(f):
            key = int(row.pop("seed")), int(row.pop("loss")), row.pop("policy")
            if key in trials:
                raise ValueError(key)
            trial = {k: int(v or "0") for k, v in row.items()}
            check(trial)
            trials[key] = trial
    return trials


def report():
    trials = read()
    for start in (681000, 781000):
        for loss in (0, 10, 20):
            baseline = []
            for mode in MODES:
                batch = [trials.pop((s, loss, mode)) for s in range(start, start + 50)]
                copies = [r["copies"] for r in batch]
                if not baseline:
                    baseline = copies
                delta = [a - b for a, b in zip(copies, baseline, strict=True)]
                # Whole seed pairs, never the 800 recipients as independent draws.
                half = 2.010 * stdev(delta) / len(delta)**0.5
                air = mean((r["reader_ms"] + r["site_ms"] + r["relay_ms"]) / 1000
                           for r in batch)
                print(start, loss, mode, sum(copies), sum(r["complete"] for r in batch),
                      sum(bool(r["all_at"]) for r in batch),
                      sum(r["useful"] for r in batch),
                      f'worst {mean(r["worst"] for r in batch):.2f}',
                      f'wait {mean(r["first_capped_ms"] for r in batch)/16000:.1f}s',
                      f'air {air:.1f}s', f'paired gain {mean(delta):.2f} +/- {half:.2f}')
    if trials:
        raise ValueError(trials.keys())


if __name__ == "__main__":
    report()
