"""The committed rule-guard results must match what the rule guards decide on today's cases.

Edit a case or a rule and this fails until results/ is regenerated (see results/README.md),
so the numbers in the README cannot quietly go stale.
"""

from __future__ import annotations

import re

import pytest

from conftest import ROOT
from guardlab.guards import RULE_GUARDS
from guardlab.report import load_rows, render
from guardlab.runner import cases_digest, decide_all

RULE_RESULTS = sorted((ROOT / "results").glob("*-rule-guards"))


def _tables(text: str) -> str:
    text = text[text.index("| Guard") :]
    return re.sub(r"<?[\d,.]+ (?:ms|s)\b", "TIME", text)


@pytest.mark.skipif(not RULE_RESULTS, reason="no committed rule-guard results")
def test_committed_rule_results_match_the_cases(suite):
    latest = RULE_RESULTS[-1]
    rows, metas = load_rows([latest])
    assert {m["cases_digest"] for m in metas} == {cases_digest(ROOT / "cases")}, (
        f"{latest.name} was made from other cases; regenerate it"
    )
    fresh = []
    for name, guard in RULE_GUARDS.items():
        repeat = max(r["rep"] for r in rows if r["guard"] == name)
        fresh += decide_all(guard(), suite, views=["shown", "hidden"], repeat=repeat)
    committed = (latest / "report.md").read_text(encoding="utf-8")
    assert _tables(render(fresh, [])) == _tables(committed)
