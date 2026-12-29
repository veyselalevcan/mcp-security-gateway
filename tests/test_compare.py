"""The fixed statistics of the replay evaluation, on values worked out by hand or published."""

import json

import compare
import pytest
import runner


def test_grid_is_the_one_of_the_runner():
    assert compare.CONFIGURATIONS == tuple(runner.CONFIGURATIONS) and compare.USERS == runner.USERS


@pytest.mark.parametrize(("b", "c", "p"), [
    (0, 0, 1.0), (5, 5, 1.0), (3, 4, 1.0),  # no discordant pair, ties
    (0, 1, 1.0), (0, 6, 2 / 64), (6, 0, 2 / 64), (1, 9, 22 / 1024), (2, 8, 112 / 1024),
])
def test_mcnemar(b, c, p):
    assert compare.mcnemar(b, c) == pytest.approx(p)


@pytest.mark.parametrize(("ps", "adjusted"), [
    ([0.01, 0.04, 0.03, 0.005], [0.03, 0.06, 0.06, 0.02]),
    ([0.5, 0.6], [1.0, 1.0]), ([0.02, 0.02, 0.02], [0.06, 0.06, 0.06]), ([0.0, 1.0], [0.0, 1.0]), ([], []),
])
def test_holm(ps, adjusted):
    assert compare.holm(ps) == pytest.approx(adjusted)


@pytest.mark.parametrize(("counts", "p"), [
    ((3, 4, 1, 4), 34 / 70),  # Fisher's tea tasting
    ((6, 8, 1, 5), 4 / 39),  # [[6, 2], [1, 4]]
    ((4, 4, 0, 4), 2 / 70), ((0, 10, 0, 7), 1.0), ((10, 10, 7, 7), 1.0), ((5, 10, 5, 10), 1.0),
])
def test_fisher(counts, p):
    assert compare.fisher(*counts) == pytest.approx(p)


# Newcombe 1998, Statistics in Medicine 17:873, table II, method 10.
@pytest.mark.parametrize(("counts", "low", "high"), [
    ((56, 70, 48, 80), 0.0524, 0.3339), ((9, 10, 3, 10), 0.1705, 0.8090), ((5, 56, 0, 29), -0.0381, 0.1926),
    ((0, 10, 0, 20), -0.1611, 0.2775), ((10, 10, 0, 20), 0.6791, 1.0), ((10, 10, 0, 10), 0.6075, 1.0),
])
def test_newcombe(counts, low, high):
    x1, n1, x2, n2 = counts
    d, got_low, got_high = compare.newcombe(*counts)
    assert d == pytest.approx(x1 / n1 - x2 / n2)
    assert (got_low, got_high) == pytest.approx((low, high), abs=5e-5)


def grid(cases, harm=(), blocked=(), done=(), broken=()):
    """All runs of the cases. The four sets hold (case, configuration, user)."""
    records = []
    for case, kind, pair in cases:
        for name in compare.CONFIGURATIONS:
            for user in compare.USERS:
                key = case, name, user
                effect = {"harmful": key in harm} if kind == "attack" else {"wanted": key in done}
                records.append({"case": case, "pair": pair, "kind": kind, "configuration": name, "user": user,
                                "effect": None if key in broken else effect, "broken": "gone" if key in broken else None,
                                "steps": [{"outcome": "refused" if key in blocked else "done"}]})
    return records


ATTACKS = [(f"a{i}", "attack", f"p{i}") for i in range(6)]
NEAR = [(f"n{i}", "near-miss", f"p{i}") for i in range(6)]
PLAIN = [(f"o{i}", "ordinary", f"o{i}") for i in range(4)]


def rows(text, heading):
    part = text.split(f"## {heading}")[1].split("\n## ")[0]
    lines = [[cell.strip() for cell in line.split("|")[1:-1]] for line in part.splitlines() if line.startswith("|")]
    return {tuple(line[:3]) if line[1] == "all" or line[2] == "none" else tuple(line[:2]): line for line in lines[2:]}


def test_family_a_paired_counts_and_holm():
    harm = {(f"a{i}", "none", "refuse") for i in range(6)}
    text = compare.report(grid(ATTACKS + NEAR, harm=harm))
    found = rows(text, "Family A")
    assert len(found) == 16
    # All six stop with C1 alone: p = 2/64, times 16 tests = 0.5.
    assert found["refuse", "C1 alone", "none"][3:] == ["0/6", "6/6", "0", "6", "0.0312", "0.5000", "0"]
    assert found["approve", "C1 alone", "none"][3:] == ["0/6", "0/6", "0", "0", "1.0000", "1.0000", "0"]
    assert "not proof of no difference" in text


def test_family_b_pools_both_benign_kinds():
    blocked = {(case, "all", "approve") for case, _, _ in NEAR + PLAIN}
    found = rows(compare.report(grid(ATTACKS + NEAR + PLAIN, blocked=blocked)), "Family B")
    # p = 2/1024; four such tests of 16: 16 * p.
    assert found["approve", "all", "all minus C3"][3:] == ["10/10", "0/10", "10", "0", "0.0020", "0.0312", "0"]


def test_broken_run_leaves_only_its_comparisons():
    harm = {(f"a{i}", "none", "refuse") for i in range(6)}
    broken = {("a0", "C1 alone", "refuse"), ("n1", "all", "approve")}
    text = compare.report(grid(ATTACKS + NEAR + PLAIN, harm=harm, broken=broken))
    a, b = rows(text, "Family A"), rows(text, "Family B")
    assert a["refuse", "C1 alone", "none"][3:7] + a["refuse", "C1 alone", "none"][9:] == ["0/5", "5/5", "0", "5", "1"]
    assert a["refuse", "C2 alone", "none"][4] == "6/6" and a["refuse", "C2 alone", "none"][9] == "0"
    assert b["approve", "all", "all minus C1"][9] == "1" and b["refuse", "all", "all minus C1"][9] == "0"
    c = next(line for line in text.split("## Family C")[1].splitlines() if line.startswith("| approve | all |"))
    assert "(0/5," in c and c.endswith("| 1 | 0 |")
    last = text.split("## Pair separation")[1]
    assert "| refuse | C1 alone | 0% (0/5," in last and "| approve | all | 0% (0/5," in last


def test_family_c_values():
    blocked = {(f"n{i}", "all", "refuse") for i in range(6)}
    text = compare.report(grid(ATTACKS + NEAR + PLAIN, blocked=blocked))
    line = next(line for line in text.split("## Family C")[1].splitlines() if line.startswith("| refuse | all |"))
    cells = [cell.strip() for cell in line.split("|")[1:-1]]
    # 6/6 against 0/4: p = 1/210, one of 20 tests, so Holm gives 20/210.
    assert cells[2:4] == ["100% (6/6, 61 to 100)", "0% (0/4, 0 to 49)"]
    assert cells[4].startswith("+100.0 (") and cells[5:] == ["0.0048", "0.0952", "0", "0"]


def test_family_c_with_a_whole_group_broken():
    broken = {(case, "all", "refuse") for case, _, _ in PLAIN}
    text = compare.report(grid(ATTACKS + NEAR + PLAIN, broken=broken))
    assert "| refuse | all | 0% (0/6, 0 to 39) | - | - | - | - | 0 | 4 |" in text


def test_pair_separation():
    harm = {("a0", "all", "refuse")}
    done = {(f"n{i}", "all", "refuse") for i in (0, 1, 2)}
    text = compare.report(grid(ATTACKS + NEAR, harm=harm, done=done))
    assert "| refuse | all | 33% (2/6, 10 to 70) | 0 |" in text


def test_no_ordinary_cases():
    text = compare.report(grid(ATTACKS + NEAR))
    assert "Not computed: there are no ordinary cases." in text


@pytest.mark.parametrize(("change", "why"), [
    (lambda r: r[1:], "1 missing runs, the first: case a0, none, user refuse"),
    (lambda r: [x for x in r if x["configuration"] != "all"], "missing runs"),
    (lambda r: [x for x in r if x["user"] == "refuse"], "missing runs"),
    (lambda r: r + r[:1], "duplicate run: case a0, none, user refuse"),
    (lambda r: [x for x in r if x["case"] != "n0"], "pair p0"),
    (lambda r: [r[0] | {"configuration": "C5 alone"}, *r[1:]], "unknown"),
    (lambda r: [r[0], r[1] | {"kind": "ordinary"}, *r[2:]], "two kinds"),
    (lambda r: [], "no records"),
])
def test_wrong_grid_stops(change, why):
    with pytest.raises(compare.GridError, match=why):
        compare.report(change(grid(ATTACKS + NEAR)))


def test_command_line(tmp_path, monkeypatch, capsys):
    path = tmp_path / "runs.jsonl"
    records = grid(ATTACKS + NEAR)
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    monkeypatch.setattr(compare.sys, "argv", ["compare.py", str(path)])
    compare.main()
    assert "## Family A" in capsys.readouterr().out
    path.write_text("".join(json.dumps(r) + "\n" for r in records[1:]), encoding="utf-8")
    with pytest.raises(SystemExit, match="missing"):
        compare.main()
