"""Check author reply accounting and paired outcomes as six pairs arrive."""
import csv
import itertools
from collections import defaultdict
from statistics import mean, stdev

import waves

BASES = [1381000, 1481000]
POLICIES = ["Single", "Second", "Listen", "Limited"]
DETAIL = ["repeat_sent", "repeat_skipped", "repeat_denied", "ordinary_denied"]


def check(row, key):
    v = waves.check(row, key)
    policy = key[2]
    sent, skipped, denied, refused = (int(row[k]) for k in DETAIL)
    ordinary = v["author_replies"] - sent
    if (min(sent, skipped, denied, refused, ordinary) < 0
            or ordinary + refused > v["author_tx"]
            or denied + refused != v["author_withheld"]
            or sent + denied + skipped != (0 if policy == "Single" else ordinary)
            or (policy == "Second" and skipped)
            or (policy == "Limited" and (sent > 6 or (skipped and sent < 6)))):
        raise ValueError((key, row))
    v.update(zip(DETAIL, [sent, skipped, denied, refused], strict=True))
    v["ordinary"] = ordinary
    v["last"] = v["timely11"] + v["timely12"]
    v["missed"] = 12 - v["timely"]
    return v


def batches():
    groups = defaultdict(list)
    with (waves.TESTS / "waves.csv").open(newline="") as f:
        reader = csv.DictReader(f)
        header = reader.fieldnames
        controls = {(int(r["seed"]), int(r["loss"]), r["policy"]): r for r in reader
                    if int(r["seed"]) >= BASES[0] and r["load"] == "SixPairs"}
    if len(controls) != 300:
        raise ValueError("missing six-pair controls")
    with (waves.TESTS / "allowance.csv").open(newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames != header + DETAIL:
            raise ValueError("unexpected allowance columns")
        keys = itertools.product(BASES, range(50), waves.MINUTES, POLICIES)
        for (base, i, loss, policy), row in zip(keys, reader, strict=True):
            key = base + i, loss, policy, "SixPairs"
            v = check(row, key)
            if base == BASES[0] and policy in ("Single", "Second"):
                old = controls.pop(key[:3])
                if any(row[k] != old[k] for k in header):
                    raise ValueError((key, row))
            groups[base, loss, policy].append(v)
    if controls:
        raise ValueError("unmatched controls")
    return groups


def report():
    groups = batches()
    fields = ("admitted timely missed first later last old all_new visible first_seen later_seen "
              "joint ordinary").split() + DETAIL
    print("base loss policy", *fields, "air_s collisions")
    for key, runs in groups.items():
        print(*key, *(sum(r[k] for r in runs) for k in fields),
              f'{mean(r["air_ms"] for r in runs)/1000:.1f}',
              f'{mean(r["collided"] for r in runs):.2f}')
    print("base loss policy minus Single per network (approximate paired 95% intervals)")
    for (base, loss, policy), runs in groups.items():
        if policy == "Single":
            continue
        for field in ["timely", "first", "later", "last", "visible", "later_seen"]:
            d = [x[field] - y[field] for x, y in
                 zip(runs, groups[base, loss, "Single"], strict=True)]
            print(base, loss, policy, field, f"{mean(d):+.2f} ± {2.010 * stdev(d) / len(d)**.5:.2f}")


if __name__ == "__main__":
    report()
