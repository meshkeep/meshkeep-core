"""Score the isolated simulated sender matrix. Standard library only."""

import argparse
import csv
import math
import sys
from collections import defaultdict
from pathlib import Path
from statistics import NormalDist

N = 2001
PROFILES = {
    (0, 0): (5, 99),
    (1, 0): (5, 99),
    (2, 0): (5, 99),
    (2, 10): (10, 95),
    (1, 20): (15, 95),
    (2, 20): (30, 90),
}
ROUTES = ("Cold", "Supplied", "Warm")


def wilson(k):
    z = NormalDist().inv_cdf(0.975)
    centre = k + z**2 / 2
    radius = z * math.sqrt(k * (1 - k / N) + z**2 / 4)
    return [f"{100*(centre + sign * radius)/(N + z**2):.2f}" for sign in (-1, 1)]


def score(rows, baseline, minutes, percentage):
    times = sorted(int(r["recorded_ms"]) for r in rows.values() if r["recorded_ms"])
    timely = {s for s, r in rows.items() if r["recorded_ms"]
              and int(r["recorded_ms"]) <= minutes * 60000}
    admitted = sum(bool(r["admission_ms"]) for r in rows.values())
    totals = [sum(int(r[field]) for r in rows.values())
              for role in ("sender", "relay", "site")
              for field in (role + "_tx", role + "_ms")]
    # Index all submissions. A missing response sorts after every observed time.
    rank = (N * 95 + 99) // 100
    p95 = times[rank - 1] if len(times) >= rank else ""
    return timely, [
        (N * percentage + 99) // 100, admitted, len(timely), *wilson(len(timely)),
        len(times) - len(timely), admitted - len(times), N - admitted,
        len(timely - baseline), len(baseline - timely), p95, *totals,
    ]


def layout(replies):
    variants = ("Single", "Identical", "Second", "Listen") if replies else ROUTES
    reference = variants[0].lower()
    bases = (381000, 481000, 581000) if replies else (381000, 481000)
    return variants, reference, bases


def validate(directory):
    """CI entry point. Check the summaries without generating radio traces."""
    overlap = {}
    seven = {}
    for filename in ("deadlines.csv", "replies.csv", "reserved.csv"):
        replies = filename != "deadlines.csv"
        budget = 6 if filename == "reserved.csv" else 7
        variants, reference, bases = layout(replies)
        with (directory / filename).open(newline="", encoding="utf8") as handle:
            rows = list(csv.DictReader(handle))
        expected = [(base, h, loss, variant) for base in bases
                    for h, loss in PROFILES for variant in variants]
        for key, row in zip(expected, rows, strict=True):
            base, hops, loss, variant = key
            actual = (int(row["base"]), int(row["hops"]), int(row["loss"]), row["route"])
            if actual != key:
                raise ValueError((filename, key, actual))
            timely = int(row["timely"])
            admitted = int(row["admitted"])
            if variant == variants[0]:
                baseline = timely
            gain = int(row[f"gain_vs_{reference}"])
            lost = int(row[f"loss_vs_{reference}"])
            required = (N * PROFILES[hops, loss][1] + 99) // 100
            if not (0 <= timely <= admitted <= N
                    and int(row["required"]) == required
                    and admitted + int(row["no_copy"]) == N
                    and admitted == timely + int(row["late"]) + int(row["no_proof"])
                    and [row["low95"], row["high95"]] == wilson(timely)
                    and 0 <= gain <= N - baseline and 0 <= lost <= baseline
                    and baseline + gain - lost == timely
                    and N <= int(row["sender_tx"]) <= budget * N):
                raise ValueError((filename, key, row))
            common = {k: v for k, v in row.items()
                      if k != "route" and "_vs_" not in k}
            if variant == "Supplied":
                overlap[key[:3]] = common
            if filename == "replies.csv":
                seven[key] = timely, admitted, int(row["sender_tx"])
            if filename == "reserved.csv":
                full, copies, packets = seven.pop(key)
                if timely > full or admitted > copies or int(row["sender_tx"]) > packets:
                    raise ValueError(("unexpected gain from stopping earlier", key))
            if filename == "replies.csv" and variant == "Single" and base != 581000 and overlap.pop(key[:3]) != common:
                raise ValueError(("baseline mismatch", key))
    if overlap:
        raise ValueError(overlap.keys())
    print("handover: 36 sender, 72 reply and 72 reserved-attempt rows checked")


def main(path, replies):
    variants, reference, bases = layout(replies)
    by_run = defaultdict(dict)
    with open(path, newline="", encoding="utf8") as handle:
        for row in csv.DictReader(handle):
            seed = int(row["seed"])
            base = seed // 10000 * 10000 + 1000
            key = (base, int(row["hops"]), int(row["loss"]), row["route"])
            if seed in by_run[key] or not base <= seed < base + N:
                raise ValueError((key, seed))
            if row["recorded_ms"] and int(row["recorded_ms"]) <= int(row["admission_ms"]):
                raise ValueError(row)
            by_run[key][seed] = row

    output = csv.writer(sys.stdout, lineterminator="\n")
    output.writerow("base hops loss route required admitted timely low95 high95 late "
                    f"no_proof no_copy gain_vs_{reference} loss_vs_{reference} p95_ms sender_tx "
                    "sender_ms relay_tx relay_ms site_tx site_ms".split())
    for base in bases:
        for (hops, loss), target in PROFILES.items():
            baseline = set()
            for route in variants:
                key = (base, hops, loss, route)
                rows = by_run.pop(key)
                if len(rows) != N:
                    raise ValueError(key)
                timely, values = score(rows, baseline, *target)
                if route == variants[0]:
                    baseline = timely
                    _, values = score(rows, baseline, *target)
                output.writerow([*key, *values])
    if by_run:
        raise ValueError(by_run.keys())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replies", action="store_true")
    parser.add_argument("path", nargs="?", help="raw CSV, omit to check committed tables")
    args = parser.parse_args()
    if args.path:
        main(args.path, args.replies)
    elif args.replies:
        parser.error("--replies needs a raw CSV")
    else:
        validate(Path(__file__).resolve().parents[2] / "crates" / "meshkeep-handover")
