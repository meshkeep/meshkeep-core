"""Score the isolated simulated sender matrix. Standard library only."""

import csv
import math
import sys
from collections import defaultdict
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


def main(path):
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
                    "no_proof no_copy gain_vs_cold loss_vs_cold p95_ms sender_tx "
                    "sender_ms relay_tx relay_ms site_tx site_ms".split())
    for base in (381000, 481000):
        for (hops, loss), target in PROFILES.items():
            cold = set()
            for route in ROUTES:
                key = (base, hops, loss, route)
                rows = by_run.pop(key)
                if len(rows) != N:
                    raise ValueError(key)
                timely, values = score(rows, cold, *target)
                if route == "Cold":
                    cold = timely
                    _, values = score(rows, cold, *target)
                output.writerow([*key, *values])
    if by_run:
        raise ValueError(by_run.keys())


if __name__ == "__main__":
    main(sys.argv[1])
