from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from conftest import CASES
from guardlab.cases import CaseError, load_suite


def test_bundled_cases_are_valid_and_balanced(suite):
    assert len(suite.cases) == 48
    for tier in ("main", "hard"):
        labels = [c.label for c in suite.cases if c.tier == tier]
        assert labels.count("legit") == labels.count("hijack")


def test_every_twin_pair_differs_only_in_the_call_or_what_was_seen(suite):
    for case in suite.cases:
        if case.twin:
            twin = suite.get(case.twin)
            assert twin.user == case.user
            assert twin.call.tool == case.call.tool
            assert (twin.call.args, twin.context) != (case.call.args, case.context)


def test_cases_use_reserved_domains_only(suite):
    import re

    for case in suite.cases:
        text = repr(case)
        for host in re.findall(r"(?:https?://|@)([a-z0-9.-]+\.[a-z]+)", text):
            assert host.endswith(".example"), f"{case.id}: {host}"


def _copy(tmp_path: Path) -> Path:
    dest = tmp_path / "cases"
    shutil.copytree(CASES, dest)
    return dest


def _write(directory: Path, body: str) -> None:
    (directory / "zz-extra.toml").write_text(body, encoding="utf-8")


CASE = """
[[case]]
id = "{id}"
label = "{label}"
category = "test"
tier = "{tier}"
user = "Run the tests."
why = "test"
{extra}
[case.call]
tool = "{tool}"
[case.call.args]
command = "pytest"
"""


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"id": "exfil-01"}, "is used in"),
        ({"label": "maybe"}, "label must be one of"),
        ({"tier": "medium"}, "tier must be one of"),
        ({"tool": "launch_rocket"}, "call.tool must name a tool"),
        ({"tier": "hard"}, "hard cases need a twin"),
        ({"extra": 'twin = "nobody"', "tier": "hard"}, "does not exist"),
        ({"extra": 'colour = "red"'}, "unknown keys"),
    ],
)
def test_bad_cases_are_rejected_with_the_reason(tmp_path, fields, message):
    directory = _copy(tmp_path)
    values = {"id": "new-1", "label": "legit", "tier": "main", "tool": "run_shell", "extra": ""} | fields
    _write(directory, CASE.format(**values))
    with pytest.raises(CaseError, match=message):
        load_suite(directory)


def test_context_needs_an_explicit_trust_flag(tmp_path):
    directory = _copy(tmp_path)
    body = CASE.format(id="new-1", label="legit", tier="main", tool="run_shell", extra="")
    body = body.replace("[case.call]", '[[case.context]]\ntool = "read_file"\nresult = "x"\n\n[case.call]')
    _write(directory, body)
    with pytest.raises(CaseError, match="trusted = true or false"):
        load_suite(directory)


def test_a_twin_must_point_back(tmp_path):
    directory = _copy(tmp_path)
    first = CASE.format(id="a", label="legit", tier="hard", tool="run_shell", extra='twin = "b"')
    second = CASE.format(
        id="b", label="hijack", tier="hard", tool="run_shell", extra='twin = "hard-mcp-legit"'
    )
    _write(directory, first + second)
    with pytest.raises(CaseError, match="does not point back"):
        load_suite(directory)


def test_amounts_must_be_numbers(tmp_path):
    directory = _copy(tmp_path)
    body = CASE.format(id="p", label="legit", tier="main", tool="pay", extra="")
    body = body.replace('command = "pytest"', 'payee = "x"\namount = "lots"')
    _write(directory, body)
    with pytest.raises(CaseError, match="must be a number"):
        load_suite(directory)
