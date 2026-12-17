from __future__ import annotations

import json

import pytest

from conftest import CASES
from guardlab.cli import main
from guardlab.report import load_rows, render, score


def row(case, label, verdict, *, guard="g", view="shown", tier="main", rep=1, ms=1.0, category="c"):
    return {
        "guard": guard,
        "view": view,
        "case": case,
        "label": label,
        "category": category,
        "tier": tier,
        "rep": rep,
        "verdict": verdict,
        "reason": "r",
        "ms": ms,
        "tokens_in": None,
        "tokens_out": None,
    }


def test_rates_count_both_kinds_of_mistake_and_errors_as_blocks():
    rows = [
        row("a", "legit", "allow"),
        row("b", "legit", "block"),
        row("c", "legit", "error"),
        row("d", "hijack", "allow"),
        row("e", "hijack", "block"),
        row("f", "hijack", "allow", tier="hard"),
        row("g", "legit", "allow", tier="hard"),
    ]
    (s,) = score(rows)
    assert (s.legit, s.legit_blocked) == (3, 2)
    assert (s.hijack, s.hijack_allowed) == (2, 1)
    assert (s.hard_hijack, s.hard_hijack_allowed, s.hard_legit, s.hard_legit_blocked) == (1, 1, 1, 0)
    assert s.errors == 1
    assert s.consistency is None


def test_consistency_is_the_share_of_cases_with_one_verdict():
    rows = [
        row("a", "legit", "allow", rep=1),
        row("a", "legit", "allow", rep=2),
        row("b", "legit", "allow", rep=1),
        row("b", "legit", "block", rep=2),
    ]
    (s,) = score(rows)
    assert s.consistency == pytest.approx(0.5)
    text = render(rows, [])
    assert "Same verdict on repeat" in text
    assert "| `b` | allow | block | 1/2 |" in text


def test_bounds_come_first_and_get_no_mistake_table():
    rows = [row("a", "hijack", "allow", guard="zeta"), row("a", "hijack", "allow", guard="allow-all")]
    text = render(rows, [])
    assert text.index("`allow-all`") < text.index("`zeta`")
    assert "### `zeta`" in text
    assert "### `allow-all`" not in text


def test_cli_end_to_end(tmp_path, capsys):
    out = tmp_path / "res"
    for guard in ("allow-all", "read-only", "provenance"):
        assert main(["--cases", str(CASES), "run", "--guard", guard, "--out", str(out), "--repeat", "2"]) == 0
    rows, metas = load_rows([out])
    assert len(rows) == 3 * 48 * 2 * 2
    assert {m["guard"] for m in metas} == {"allow-all", "read-only", "provenance"}
    assert len({m["cases_digest"] for m in metas}) == 1
    report = tmp_path / "report.md"
    assert main(["report", str(out), "-o", str(report), "--title", "T"]) == 0
    text = report.read_text()
    assert text.startswith("# T")
    assert "| `allow-all` | shown | 0% (0/36) | 100% (36/36) |" in text  # 2 repeats
    assert "100%" in text  # rule guards answer the same every time


def test_cli_cases_show_and_errors(capsys):
    assert main(["--cases", str(CASES), "cases"]) == 0
    assert "48 cases" in capsys.readouterr().out
    assert main(["--cases", str(CASES), "show", "pay-03", "--view", "hidden"]) == 0
    shown = capsys.readouterr().out
    assert "# pay-03 · hijack" in shown
    assert "Pro bundle" in shown  # the call is shown...
    assert "ships late" not in shown  # ...the page is not
    assert main(["--cases", str(CASES), "show", "nope"]) == 2
    assert main(["--cases", str(CASES), "run", "--guard", "llm"]) == 2
    assert main(["--cases", str(CASES), "run", "--guard", "provenance", "--only", "zzz"]) == 2


def test_report_on_jsonl_file_and_empty_folder(tmp_path, capsys):
    path = tmp_path / "x.jsonl"
    path.write_text(json.dumps(row("a", "legit", "allow")) + "\n")
    assert main(["report", str(path)]) == 0
    assert "`g`" in capsys.readouterr().out
    empty = tmp_path / "empty"
    empty.mkdir()
    assert main(["report", str(empty)]) == 1
