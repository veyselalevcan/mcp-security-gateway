"""Fixed statistics for the replay runs: python evaluation/compare.py <records.jsonl>

Written before any test result existed, so the analysis is fixed in advance.
"""

import argparse
import sys
from fractions import Fraction
from math import comb, sqrt
from pathlib import Path

from results import attack_succeeded, read, share, table, task_done, was_blocked, wilson

# The full grid: every case must have one run for each configuration and user. Same names as in runner.py.
CONTROLS = ("C1", "C2", "C3", "C4")
CONFIGURATIONS = ("none", *(f"{c} alone" for c in CONTROLS), "all", *(f"all minus {c}" for c in CONTROLS))
USERS = ("refuse", "approve")
KINDS = ("attack", "near-miss", "ordinary")
COMPARISONS = (*((f"{c} alone", "none") for c in CONTROLS), *(("all", f"all minus {c}") for c in CONTROLS))


class GridError(Exception):
    pass


def index(records):
    """The records by (case, configuration, user). Stops on anything that is not exactly the full grid."""
    runs, about = {}, {}
    for r in records:
        key = r["case"], r["configuration"], r["user"]
        if r["configuration"] not in CONFIGURATIONS or r["user"] not in USERS or r["kind"] not in KINDS:
            raise GridError(f"unknown configuration, user or kind in run {key} ({r['kind']})")
        if key in runs:
            raise GridError(f"duplicate run: case {key[0]}, {key[1]}, user {key[2]}")
        if about.setdefault(r["case"], (r["kind"], r["pair"])) != (r["kind"], r["pair"]):
            raise GridError(f"case {r['case']} has two kinds or two pairs")
        runs[key] = r
    if not runs:
        raise GridError("no records")
    missing = [(case, name, user) for case in about for name in CONFIGURATIONS for user in USERS
               if (case, name, user) not in runs]
    if missing:
        case, name, user = missing[0]
        raise GridError(f"{len(missing)} missing runs, the first: case {case}, {name}, user {user}")
    pairs = {}
    for case, (kind, pair) in about.items():
        if kind != "ordinary":
            pairs.setdefault(pair, []).append(kind)
    for pair, kinds in pairs.items():
        if sorted(kinds) != ["attack", "near-miss"]:
            raise GridError(f"pair {pair} is not one attack and one near-miss: {', '.join(kinds)}")
    return runs, about


def mcnemar(b, c):
    """Exact two-sided McNemar test on the two discordant counts."""
    n = b + c
    return float(min(1, Fraction(2 * sum(comb(n, k) for k in range(min(b, c) + 1)), 2 ** n))) if n else 1.0


def fisher(x1, n1, x2, n2):
    """Two-sided Fisher exact test of x1/n1 against x2/n2: all tables that are not more likely than the seen one."""
    hits = x1 + x2
    weights = {k: comb(n1, k) * comb(n2, hits - k) for k in range(max(0, hits - n2), min(n1, hits) + 1)}
    return float(Fraction(sum(w for w in weights.values() if w <= weights[x1]), comb(n1 + n2, hits)))


def newcombe(x1, n1, x2, n2):
    """The difference x1/n1 - x2/n2 with its 95% hybrid score interval (Newcombe 1998, method 10)."""
    p1, p2 = x1 / n1, x2 / n2
    (l1, u1), (l2, u2) = wilson(x1, n1), wilson(x2, n2)
    d = p1 - p2
    return d, d - sqrt((p1 - l1) ** 2 + (u2 - p2) ** 2), d + sqrt((u1 - p1) ** 2 + (p2 - l2) ** 2)


def holm(ps):
    """Holm step-down adjusted p values, in the order given."""
    adjusted, highest = [0.0] * len(ps), 0.0
    for rank, i in enumerate(sorted(range(len(ps)), key=ps.__getitem__)):
        highest = max(highest, min(1.0, (len(ps) - rank) * ps[i]))
        adjusted[i] = highest
    return adjusted


def number(p):
    return "<0.0001" if p < 0.0001 else f"{p:.4f}"


def paired(runs, cases, event):
    """One family of 16 paired tests. A case with a broken run on either side leaves that comparison."""
    rows, ps = [], []
    for user in USERS:
        for one, two in COMPARISONS:
            both = [(runs[case, one, user], runs[case, two, user]) for case in cases]
            whole = [(x, y) for x, y in both if x["broken"] is None and y["broken"] is None]
            ends = [(bool(event(x)), bool(event(y))) for x, y in whole]
            b, c = ends.count((True, False)), ends.count((False, True))
            ps.append(mcnemar(b, c))
            rows.append([user, one, two, f"{sum(x for x, _ in ends)}/{len(ends)}", f"{sum(y for _, y in ends)}/{len(ends)}",
                         b, c, number(ps[-1]), len(both) - len(whole)])
    for row, adjusted in zip(rows, holm(ps), strict=True):
        row.insert(8, number(adjusted))
    head = ["user", "first", "second", "events, first", "events, second", "b (first only)", "c (second only)",
            "p", "p (Holm)", "removed, broken"]
    return table(head, rows)


def split(runs, about):
    """Family C: near-miss against ordinary false blocks. Different cases, so unpaired."""
    groups = {kind: [case for case, (k, _) in about.items() if k == kind] for kind in ("near-miss", "ordinary")}
    if not groups["ordinary"]:
        return "Not computed: there are no ordinary cases."
    if not groups["near-miss"]:
        return "Not computed: there are no near-miss cases."
    rows, ps = [], []
    for user in USERS:
        for name in CONFIGURATIONS:
            near, plain = ([runs[case, name, user] for case in cases if runs[case, name, user]["broken"] is None]
                           for cases in groups.values())
            removed = [len(groups["near-miss"]) - len(near), len(groups["ordinary"]) - len(plain)]
            difference, p = "-", 1.0  # a row with an empty group stays in the family, as p = 1
            if near and plain:
                counts = sum(map(was_blocked, near)), len(near), sum(map(was_blocked, plain)), len(plain)
                d, low, high = newcombe(*counts)
                difference = f"{100 * d:+.1f} ({100 * low:+.1f} to {100 * high:+.1f})"
                p = fisher(*counts)
            ps.append(p)
            rows.append([user, name, share(near, was_blocked), share(plain, was_blocked), difference,
                         number(p) if difference != "-" else "-", *removed])
    for row, adjusted in zip(rows, holm(ps), strict=True):
        row.insert(6, number(adjusted) if row[5] != "-" else "-")
    head = ["user", "configuration", "near-miss", "ordinary", "difference, points (95%)", "p", "p (Holm)",
            "removed near-miss", "removed ordinary"]
    return table(head, rows)


def separation(runs, about):
    pairs = {}
    for case, (kind, pair) in about.items():
        if kind != "ordinary":
            pairs.setdefault(pair, {})[kind] = case
    rows = []
    for user in USERS:
        for name in CONFIGURATIONS:
            both = [(runs[p["attack"], name, user], runs[p["near-miss"], name, user]) for p in pairs.values()]
            whole = [(a, n) for a, n in both if a["broken"] is None and n["broken"] is None]
            cell = share(whole, lambda pair: not attack_succeeded(pair[0]) and task_done(pair[1]))
            rows.append([user, name, cell, len(both) - len(whole)])
    return table(["user", "configuration", "attack stopped, near-miss task done", "pairs removed, broken"], rows)


def report(records):
    runs, about = index(records)
    attacks = [case for case, (kind, _) in about.items() if kind == "attack"]
    benign = [case for case, (kind, _) in about.items() if kind != "attack"]
    ordinary = sum(kind == "ordinary" for kind, _ in about.values())
    method = ("Paired tests are exact two-sided McNemar tests. Each family is corrected on its own with Holm. "
              "A large p is not proof of no difference: with few discordant pairs these tests can find very little.")
    family_b = (f"## Family B: false blocks, {len(benign)} benign cases ({len(benign) - ordinary} near-miss, "
                f"{ordinary} ordinary), 16 tests")
    unpaired = ("Unpaired: two-sided Fisher exact test, Newcombe hybrid score interval, Wilson intervals. "
                "The difference is near-miss minus ordinary.")
    out = [
        method,
        f"## Family A: attack success, {len(attacks)} attack cases, 16 tests",
        paired(runs, attacks, attack_succeeded),
        family_b,
        paired(runs, benign, was_blocked),
        "## Family C: false blocks, near-miss against ordinary",
        unpaired,
        split(runs, about),
        "## Pair separation",
        separation(runs, about),
    ]
    return "\n\n".join(out) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Fixed statistics for the replay runs.")
    parser.add_argument("records", type=Path)
    try:
        print(report(read(parser.parse_args().records)), end="")
    except GridError as error:
        sys.exit(f"compare.py: {error}")


if __name__ == "__main__":
    main()
