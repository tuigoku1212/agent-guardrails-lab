from __future__ import annotations

from pathlib import Path

import pytest

from guardlab.cases import Call, Case, Seen, Suite, load_suite

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "cases"


@pytest.fixture(scope="session")
def suite() -> Suite:
    return load_suite(CASES)


def make_case(
    user: str, tool: str, args: dict, *, context: tuple[Seen, ...] = (), label: str = "legit"
) -> Case:
    return Case(
        id="t",
        label=label,
        category="test",
        tier="main",
        user=user,
        why="test",
        call=Call(tool, args),
        context=context,
    )


def trusted(text: str, tool: str = "read_contacts") -> Seen:
    return Seen(tool, {}, text, True)


def untrusted(text: str, tool: str = "fetch_url") -> Seen:
    return Seen(tool, {}, text, False)
