"""Score independent sender clocks and compare the two-author control."""
import csv
import itertools
from collections import defaultdict
from pathlib import Path
from statistics import mean, stdev

TESTS = Path(__file__).resolve().parents[2] / "crates/meshkeep-handover/tests"
FIRST, FRESH = 1281000, 1381000
MINUTES = {0: 5, 10: 10, 20: 30}
LOAD = {"Both": 2, "Solo": 1, "Pair": 2, "SixPairs": 12}
FIELDS = ("admitted old all_new worst visible new first_wait_ms air_ms withheld collided "
          "reader_tx author_tx reader_replies author_replies author_withheld").split()


def check(row, key):
    _, loss, policy, load = key
    if (int(row["seed"]), int(row["loss"]), row["policy"], row["load"]) != key:
        raise ValueError((key, row))
    n = LOAD[load]
    v = {k: int(row[k]) for k in FIELDS}
    if (min(v.values()) < 0 or None in row or v["air_ms"] == 0
            or not n <= v["author_tx"] <= 7 * n
            or not v["reader_replies"] <= v["reader_tx"] <= 96
            or v["author_replies"] > 24 or v["author_withheld"] > v["withheld"]
            or v["author_replies"] + v["author_withheld"] >
            (1 if policy == "Single" else 2) * v["author_tx"]
            or v["first_wait_ms"] > 16 * 3600000
            or not 16 * max(v["worst"], v["old"]) <= v["visible"] <= 256
            or 16 * v["old"] + (16 - v["old"]) * v["worst"] > v["visible"]
            or v["visible"] > 240 + v["old"]
            or not v["all_new"] * n <= v["new"] <= 16 * (n - 1) + v["all_new"]):
        raise ValueError((key, v))

    for i in range(1, 13):
        fields = row[f"stored_{i}"], row[f"confirmed_{i}_ms"], row[f"seen_{i}"]
        if i > n:
            if fields != ("", "", ""):
                raise ValueError((key, i, fields))
            continue
        stored, elapsed, seen = fields
        ms = int(elapsed or 0)
        latest = (60 - 2 - 5 * ((i - 1) // 2)) * 60000
        if (stored not in ("0", "1") or (elapsed and not 0 < ms <= latest * int(stored))
                or not 0 <= int(seen) <= 16 * int(stored) or int(seen) < v["all_new"]):
            raise ValueError((key, i, fields))
        v[f"accepted{i}"] = int(stored)
        v[f"timely{i}"] = int(0 < ms <= MINUTES[loss] * 60000)
        v[f"visible{i}"] = int(seen)

    def count(field, start=1):
        return sum(v[f"{field}{i}"] for i in range(start, n + 1))

    if count("accepted") != v["admitted"] or count("visible") != v["new"]:
        raise ValueError((key, v))
    v["timely"] = count("timely")
    v["later"] = count("timely", 3)
    v["first"] = v["timely"] - v["later"]
    v["later_seen"] = count("visible", 3)
    v["first_seen"] = v["new"] - v["later_seen"]
    v["joint"] = int(v["timely"] == n and v["old"] == v["all_new"] == 16)
    return v


def batches():
    with (TESTS / "independent.csv").open(newline="") as f:
        controls = {(int(r["seed"]), int(r["loss"]), r["policy"]): r
                    for r in csv.DictReader(f) if int(r["seed"]) >= FIRST
                    and r["timing"] == "Redraw" and r["order"] == "FirstRead"}
    if len(controls) != 300:
        raise ValueError("missing prior controls")
    groups = defaultdict(list)
    seeds = [*range(FIRST, FIRST + 50), *range(FRESH, FRESH + 50)]
    keys = itertools.product(seeds, MINUTES, ["Single", "Second"], LOAD)
    with (TESTS / "waves.csv").open(newline="") as f:
        reader = csv.DictReader(f)
        header = ["seed", "loss", "policy", "load", *FIELDS]
        for i in range(1, 13):
            header.extend([f"stored_{i}", f"confirmed_{i}_ms", f"seen_{i}"])
        if reader.fieldnames != header:
            raise ValueError("unexpected wave columns")
        for key, row in zip(keys, reader, strict=True):
            v = check(row, key)
            seed, loss, policy, load = key
            if seed < FRESH and load == "Both":
                old = controls.pop(key[:3])
                names = {"a_ms": "confirmed_1_ms", "b_ms": "confirmed_2_ms", "both": "all_new"}
                if any(row[names.get(k, k)] != value for k, value in old.items()
                       if k not in ("order", "timing")):
                    raise ValueError((key, old, row))
            base = FIRST if seed < FRESH else FRESH
            groups[base, loss, policy, load].append(v)
    if controls:
        raise ValueError("unmatched prior controls")
    return groups


def report():
    groups = batches()
    totals = ("admitted timely first later old all_new visible first_seen later_seen joint "
              "author_replies author_withheld withheld").split()
    print("base loss reply load", *totals, "worst wait_s air_s collisions timely_by_pair")
    for key, runs in groups.items():
        by_pair = [sum(r[f"timely{i}"] + r[f"timely{i+1}"] for r in runs)
                   for i in range(1, LOAD[key[-1]], 2)]
        print(*key, *(sum(r[k] for r in runs) for k in totals),
              f'{mean(r["worst"] for r in runs):.2f}',
              f'{mean(r["first_wait_ms"] for r in runs)/16000:.1f}',
              f'{mean(r["air_ms"] for r in runs)/1000:.1f}',
              f'{mean(r["collided"] for r in runs):.2f}', *by_pair)
    print("base loss Second minus Single per six-pair group (approximate paired 95% intervals)")
    for base, loss in itertools.product([FIRST, FRESH], MINUTES):
        a, b = (groups[base, loss, policy, "SixPairs"] for policy in ["Second", "Single"])
        for field in ["first", "later", "later_seen"]:
            d = [x[field] - y[field] for x, y in zip(a, b, strict=True)]
            print(base, loss, field, f"{mean(d):+.2f} ± {2.010 * stdev(d) / len(d)**.5:.2f}")


if __name__ == "__main__":
    report()
