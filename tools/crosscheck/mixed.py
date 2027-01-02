"""Score the two-author controls by group. No network or radio required."""
import csv
import itertools
from collections import defaultdict
from pathlib import Path
from statistics import mean, stdev

TESTS = Path(__file__).resolve().parents[2] / "crates/meshkeep-handover/tests"
MINUTES = {0: 5, 10: 10, 20: 30}
MODES = ["Single", "Second", "Listen"]
TIMINGS = ["Original", "ShiftReaders", "WiderRetries"]
LOADS = ["Authors", "Both"]
STARTS = ["false", "true"]
FIRST, FRESH = 881000, 981000


def parse(name, expected):
    with (TESTS / name).open(encoding="utf8", newline="") as f:
        for row, key in zip(csv.DictReader(f), expected, strict=True):
            if any(v is None or (v == "" and k not in {"a_ms", "b_ms"})
                   for k, v in row.items()):
                raise ValueError(row)
            if name in {"orders.csv", "first-read.csv", "independent.csv"}:
                seed, loss, policy, order, *timing = key
                if timing and row.pop("timing") != timing[0]:
                    raise ValueError(key)
                if row.pop("order") != order:
                    raise ValueError(key)
                load, spread = "Both", "true"
                row.update(load=load, spread=spread)
            else:
                seed, loss, load, spread, policy = key
            if (int(row["seed"]), int(row.get("loss", 0)), row["load"], row["spread"],
                    row.get("policy", row.get("timing"))) != (seed, loss, load, spread, policy):
                raise ValueError((key, row))
            values = {k: int(v or 0) for k, v in row.items()
                      if k not in {"spread", "load", "policy", "timing"}}
            v = values
            if "reader_tx" in values:
                if not (0 <= v["reader_replies"] <= v["reader_tx"] <= 96
                        and 0 <= v["author_tx"] <= 14
                        and 0 <= v["author_replies"] <= min(24, 2 * v["author_tx"])):
                    raise ValueError(row)
            if "site_tx" in values:
                if v["site_tx"] != v["reader_replies"] + v["author_replies"]:
                    raise ValueError(row)
                values["air_ms"] = sum(v[r + "_ms"] for r in ("site", "relay", "author", "reader"))
            a, b = values["a_ms"], values["b_ms"]
            values["timely"] = sum(0 < t <= MINUTES[loss] * 60000 for t in (a, b))
            values["pair"] = int(values["timely"] == 2)
            values["joint"] = int(values["pair"] and values["old"] == values["both"] == 16)
            values["confirmed"] = int(a > 0) + int(b > 0)
            if not (0 <= values["confirmed"] <= values["admitted"] <= 2
                    and 0 <= values["old"] * 16 <= values["visible"] <= 256
                    and 0 <= values["both"] * 2 <= values["new"] <= 16 * values["admitted"]
                    and values["worst"] * 16 <= values["visible"]
                    and (load != "Authors" or values["visible"] + values["new"] == 0)
                    and (load != "Readers" or values["admitted"] == 0)):
                raise ValueError(row)
            yield key, values


def batches():
    groups = defaultdict(list)
    cases = [("Readers", "false", "Single"), *itertools.product(LOADS, STARTS, MODES)]
    keys = ((s, loss, *case) for s in range(FIRST, FIRST + 50) for loss in MINUTES for case in cases)
    originals = {}
    for key, v in parse("mixed.csv", keys):
        seed, loss, load, spread, policy = key
        groups[FIRST, loss, load, spread, policy].append(v)
        if loss == 0 and policy == "Single" and load != "Readers":
            originals[seed, load, spread] = v
    seeds = [*range(FIRST, FIRST + 50), *range(FRESH, FRESH + 50)]
    keys = itertools.product(seeds, [0], LOADS, STARTS, TIMINGS)
    for key, v in parse("timing.csv", keys):
        seed, loss, load, spread, timing = key
        base = FIRST if seed < FRESH else FRESH
        if timing == "Original" and base == FIRST:
            prior = originals.pop((seed, load, spread))
            if any(prior[k] != n for k, n in v.items()):
                raise ValueError(key)
        groups[base, loss, load, spread, timing].append(v)
    if originals:
        raise ValueError(originals.keys())
    return groups


def report():
    groups = batches()
    columns = "admitted confirmed timely pair old both joint visible new withheld".split()
    print("base loss load spread condition", *columns, "air_s paired_timely_per_group")
    for key, runs in groups.items():
        reference = "Original" if key[-1] in TIMINGS else "Single"
        controls = groups[(*key[:-1], reference)]
        diff = [a["timely"] - b["timely"] for a, b in zip(runs, controls, strict=True)]
        print(*key, *(sum(r[k] for r in runs) for k in columns),
              f'{mean(r["air_ms"] for r in runs)/1000:.1f}',
              f'{mean(diff):+.2f} +/- {2.010*stdev(diff)/len(diff)**.5:.2f}')


    reader_order(groups)


def reader_order(controls):
    orders = ["Oldest", "Recent", "Alternate"]
    later = 1081000
    seeds = [*range(FIRST, FIRST + 50), *range(later, later + 50)]
    cases = itertools.product(seeds, MINUTES, MODES[:2], orders)
    groups = defaultdict(list)
    for (seed, loss, policy, order), v in parse("orders.csv", cases):
        base = FIRST if seed < later else later
        if base == FIRST and order == "Oldest":
            old = controls[FIRST, loss, "Both", "true", policy][seed - FIRST]
            if any(old[k] != n for k, n in v.items()):
                raise ValueError((seed, loss, policy))
        groups[base, loss, policy, order].append(v)
    columns = "timely pair old both joint visible new".split()
    fresh = 1181000
    seeds = [*range(later, later + 50), *range(fresh, fresh + 50)]
    cases = itertools.product(seeds, MINUTES, MODES[:2], [*orders, "FirstRead"])
    for (seed, loss, policy, order), v in parse("first-read.csv", cases):
        if seed < fresh and order != "FirstRead":
            if groups[later, loss, policy, order][seed - later] != v:
                raise ValueError((seed, loss, policy, order))
            continue
        base = later if seed < fresh else fresh
        groups[base, loss, policy, order].append(v)
    print("base loss reply order", *columns, "worst wait_s air_s paired_both_per_group")
    for key, runs in groups.items():
        reference = groups[(*key[:-1], "Oldest")]
        diff = [a["both"] - b["both"] for a, b in zip(runs, reference, strict=True)]
        print(*key, *(sum(r[k] for r in runs) for k in columns),
              f'{mean(r["worst"] for r in runs):.2f}',
              f'{mean(r["first_wait_ms"] for r in runs)/16000:.1f}',
              f'{mean(r["air_ms"] for r in runs)/1000:.1f}',
              f'{mean(diff):+.2f} +/- {2.010*stdev(diff)/len(diff)**.5:.2f}')

    independent(groups, fresh)


def independent(prior, overlap):
    fresh = 1281000
    seeds = [*range(overlap, overlap + 50), *range(fresh, fresh + 50)]
    timings = ["Original", "FixedPhase", "Redraw"]
    cases = itertools.product(seeds, MINUTES, MODES[:2], ["Oldest", "FirstRead"], timings)
    groups = defaultdict(list)
    compared = 0
    for (seed, loss, policy, order, timing), v in parse("independent.csv", cases):
        base = overlap if seed < fresh else fresh
        if timing == "Original" and base == overlap:
            prev = prior[base, loss, policy, order][seed - base]
            if any(v[k] != n for k, n in prev.items()):
                raise ValueError((seed, loss, policy, order))
            compared += 1
        if (min(v.values()) < 0 or v["first_wait_ms"] > 16 * 3600000
                or v["worst"] > 16 or v["air_ms"] == 0 or v["author_tx"] < 2
                or v["author_replies"] > v["author_tx"] * (1 if policy == "Single" else 2)):
            raise ValueError(v)
        groups[base, loss, policy, order, timing].append(v)
    if compared != 600:
        raise ValueError(compared)

    def paired(runs, controls, key):
        delta = [a[key] - b[key] for a, b in zip(runs, controls, strict=True)]
        return f"{mean(delta):+.2f}±{2.010 * stdev(delta) / len(delta)**.5:.2f}"

    columns = "admitted timely pair old both joint visible new withheld".split()
    print("base loss reply order timing", *columns, "worst wait_s air_s collisions delta_timely delta_both")
    for key, runs in groups.items():
        ref = groups[(*key[:-1], "Original")]
        print(*key, *(sum(r[k] for r in runs) for k in columns),
              f'{mean(r["worst"] for r in runs):.2f}',
              f'{mean(r["first_wait_ms"] for r in runs)/16000:.1f}',
              f'{mean(r["air_ms"] for r in runs)/1000:.1f}',
              f'{mean(r["collided"] for r in runs):.2f}',
              paired(runs, ref, "timely"), paired(runs, ref, "both"))


if __name__ == "__main__":
    report()
