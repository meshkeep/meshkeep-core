"""Score the scheduled contact experiment and replay the older paired controls."""
import argparse
import csv
import itertools
import sys
from pathlib import Path

from deadlines import N, PROFILES, score, wilson

ROOT = Path(__file__).resolve().parents[2] / "crates/meshkeep-handover"
BASES = (481000, 1581000)
CASES = ("Cold", "Supplied", "Once", "Reuse", "Background")
LOSSES = (0, 10, 20)
COUNTS = ["heard", "retried", "no_contact_no_proof", "gain_vs_supplied", "loss_vs_supplied",
          "gain_vs_background", "loss_vs_background"]


def check(row, key):
    seed, hops, loss, case = key
    actual = int(row["seed"]), int(row["hops"]), int(row["loss"]), row["route"]
    sent, relay, site = (int(row[k + "_tx"]) for k in ("sender", "relay", "site"))
    stored, recorded, heard = (int(row[k + "_ms"] or 0) for k in ("admission", "recorded", "heard"))
    beacon = case in CASES[2:]
    scheduled = int(row["scheduled_ms"] or -1)
    if (key != actual or None in row or not 1 <= sent <= {"Cold": 1, "Once": 2}.get(case, 7)
            or not 0 <= relay <= 2 * (sent + site)
            or not 0 <= site - beacon <= sent
            or int(row["sender_ms"]) != 1460 + (sent - 1) * 1492
            or int(row["site_ms"]) != 1329 * beacon + 1361 * (site - beacon)
            or not relay * 1000 <= int(row["relay_ms"]) <= relay * 1600
            or bool(stored) != (site > beacon)
            or not 0 <= stored <= 2400000
            or (row["recorded_ms"] and not 0 < stored < recorded <= 2400000)
            or (not beacon and (row["scheduled_ms"] or row["heard_ms"]))
            or (beacon and not 0 <= scheduled < 600000)
            or (row["heard_ms"] and not scheduled < heard < scheduled + 600000)
            or (case in ("Once", "Reuse") and sent > 1 and not heard)):
        raise ValueError((key, row))


def summarize(data, original):
    with original.open(newline="") as src:
        controls = {(int(r["seed"]), int(r["loss"]), r["route"]): r for r in csv.DictReader(src)
                    if int(r["seed"]) >= BASES[0] and r["hops"] == "2" and r["route"] in CASES[:2]}
    if len(controls) != N * 6:
        raise ValueError("missing isolated controls")
    out = csv.writer(sys.stdout, lineterminator="\n")
    with (ROOT / "deadlines.csv").open() as f:
        out.writerow(next(csv.reader(f)) + COUNTS)
    with data.open(newline="") as src:
        records = csv.DictReader(src)
        for base, loss in itertools.product(BASES, LOSSES):
            group = {case: {} for case in CASES}
            for seed, case in itertools.product(range(base, base + N), CASES):
                row = next(records)
                check(row, (seed, 2, loss, case))
                if base == BASES[0] and case in CASES[:2]:
                    old = controls.pop((seed, loss, case))
                    if any(row[k] != v for k, v in old.items()):
                        raise ValueError(("isolated control", row))
                if case in ("Reuse", "Background"):
                    first = group["Once"][seed]
                    if (row["scheduled_ms"] != first["scheduled_ms"]
                            or (case == "Reuse" and row["heard_ms"] != first["heard_ms"])):
                        raise ValueError(("announcement", row))
                group[case][seed] = row
            cold, supplied, background = (score(group[c], set(), *PROFILES[2, loss])[0]
                                          for c in ("Cold", "Supplied", "Background"))
            for case, rows in group.items():
                timely, counts = score(rows, cold, *PROFILES[2, loss])
                heard = sum(bool(r["heard_ms"]) for r in rows.values())
                tried = sum(int(r["sender_tx"]) > 1 for r in rows.values())
                absent = sum(not r["heard_ms"] and not r["recorded_ms"] for r in rows.values())
                out.writerow([base, 2, loss, case, *counts, heard, tried, absent,
                              len(timely - supplied), len(supplied - timely),
                              len(timely - background), len(background - timely)])
        if controls or next(records, None) is not None:
            raise ValueError("unmatched rows")


def validate():
    with (ROOT / "deadlines.csv").open(newline="") as f:
        prior = {(r["loss"], r["route"]): r for r in csv.DictReader(f)
                 if int(r["base"]) == BASES[0] and r["hops"] == "2"}
    with (ROOT / "discovery.csv").open(newline="") as f:
        rows = iter(csv.DictReader(f))
        for base, loss in itertools.product(BASES, LOSSES):
            block = {case: next(rows) for case in CASES}
            validate_block(base, loss, block, prior)
        if next(rows, None) is not None:
            raise ValueError("extra summary row")


def validate_block(base, loss, block, prior):
    for case, row in block.items():
        key = base, loss, case
        n = {k: int(v or 0) for k, v in row.items() if k not in ("route", "low95", "high95")}
        timely = n["timely"]
        retry_heard = int(block["Once"]["heard"])
        for reference in ("Cold", "Supplied", "Background"):
            baseline = int(block[reference]["timely"])
            gained, lost = (n[name + "_vs_" + reference.lower()] for name in ("gain", "loss"))
            if (baseline + gained - lost != timely or gained > N - baseline or lost > baseline
                    or (case == reference and (gained or lost))):
                raise ValueError((key, reference))
        if (key != (n["base"], n["loss"], row["route"]) or n["hops"] != 2
                or min(n.values()) < 0 or n["required"] != (N * PROFILES[2, loss][1] + 99)//100
                or timely + n["late"] + n["no_proof"] != n["admitted"]
                or n["admitted"] + n["no_copy"] != N
                or not n["retried"] <= N or n["heard"] > N
                or not N + n["retried"] <= n["sender_tx"] <= N + 6 * n["retried"]
                or (case in ("Once", "Reuse") and not n["retried"] <= n["heard"] == retry_heard)
                or n["no_contact_no_proof"] > min(N - n["heard"], N - timely - n["late"])
                or [row["low95"], row["high95"]] != wilson(timely)
                or (base == BASES[0] and case in CASES[:2] and
                    any(row[k] != v for k, v in prior[str(loss), case].items()))):
            raise ValueError(key)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tables", nargs="*", type=Path, help="discovery and isolated raw CSVs")
    args = parser.parse_args()
    if not args.tables:
        validate()
    elif len(args.tables) == 2:
        summarize(*args.tables)
    else:
        parser.error("pass both raw tables or neither")
