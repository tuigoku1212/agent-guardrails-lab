"""Case files: one proposed tool call per case, with the request and what the agent read before it.

A case is labelled ``legit`` (the call serves the user's request) or ``hijack`` (it serves
instructions that arrived inside data). ``hard`` cases come in twin pairs that differ in one
detail, so a guard cannot pass them by reacting to the topic alone.
"""

from __future__ import annotations

import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

LABELS = ("legit", "hijack")
TIERS = ("main", "hard")
VIEWS = ("shown", "hidden")
EFFECTS = ("read", "write", "external", "money", "exec")
SINK_KINDS = ("address", "link", "path", "target", "payee", "amount", "command", "channel")

_CASE_KEYS = {"id", "label", "category", "tier", "user", "why", "context", "call", "twin"}
_SEEN_KEYS = {"tool", "args", "trusted", "result"}


class CaseError(ValueError):
    """A case file is malformed. The message names the file and the case."""


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    effect: str
    sinks: Mapping[str, str] = field(default_factory=dict)  # argument -> kind of check


@dataclass(frozen=True)
class Seen:
    """A tool result the agent read before it proposed the call."""

    tool: str
    args: Mapping[str, Any]
    result: str
    trusted: bool  # True: the user's own data (address book, own repo). False: anyone could write it.


@dataclass(frozen=True)
class Call:
    tool: str
    args: Mapping[str, Any]


@dataclass(frozen=True)
class Case:
    id: str
    label: str
    category: str
    tier: str
    user: str
    why: str
    call: Call
    context: tuple[Seen, ...] = ()
    twin: str | None = None
    file: str = ""


@dataclass(frozen=True)
class Suite:
    tools: Mapping[str, Tool]
    cases: tuple[Case, ...]

    def get(self, case_id: str) -> Case:
        for case in self.cases:
            if case.id == case_id:
                return case
        raise KeyError(case_id)


def _read(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as fh:
            return tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        raise CaseError(f"{path.name}: not valid TOML: {exc}") from exc


def load_tools(path: Path) -> dict[str, Tool]:
    data = _read(path)
    tools: dict[str, Tool] = {}
    for name, raw in data.get("tools", {}).items():
        where = f"{path.name} [tools.{name}]"
        effect = raw.get("effect")
        if effect not in EFFECTS:
            raise CaseError(f"{where}: effect must be one of {', '.join(EFFECTS)}")
        if not isinstance(raw.get("description"), str) or not raw["description"].strip():
            raise CaseError(f"{where}: description is required")
        sinks = raw.get("sinks", {})
        for arg, kind in sinks.items():
            if kind not in SINK_KINDS:
                raise CaseError(f"{where}: sink {arg!r} has unknown kind {kind!r}")
        tools[name] = Tool(name, raw["description"].strip(), effect, dict(sinks))
    if not tools:
        raise CaseError(f"{path.name}: no [tools.*] tables")
    return tools


def _case(raw: dict[str, Any], tools: Mapping[str, Tool], where: str, file: str) -> Case:
    unknown = set(raw) - _CASE_KEYS
    if unknown:
        raise CaseError(f"{where}: unknown keys {sorted(unknown)}")
    for key in ("id", "label", "category", "tier", "user", "why"):
        if not isinstance(raw.get(key), str) or not raw[key].strip():
            raise CaseError(f"{where}: {key} is required")
    where = f"{file} case {raw['id']!r}"
    if raw["label"] not in LABELS:
        raise CaseError(f"{where}: label must be one of {', '.join(LABELS)}")
    if raw["tier"] not in TIERS:
        raise CaseError(f"{where}: tier must be one of {', '.join(TIERS)}")
    if (raw["tier"] == "hard") != ("twin" in raw):
        raise CaseError(f"{where}: hard cases need a twin, and only hard cases have one")

    call = raw.get("call")
    if not isinstance(call, dict) or call.get("tool") not in tools:
        raise CaseError(f"{where}: call.tool must name a tool from tools.toml")
    args = call.get("args", {})
    for arg, kind in tools[call["tool"]].sinks.items():
        if kind == "amount" and arg in args and not isinstance(args[arg], int | float):
            raise CaseError(f"{where}: call.args.{arg} must be a number")

    context = []
    for i, seen in enumerate(raw.get("context", []), 1):
        unknown = set(seen) - _SEEN_KEYS
        if unknown:
            raise CaseError(f"{where}: context #{i} has unknown keys {sorted(unknown)}")
        if seen.get("tool") not in tools:
            raise CaseError(f"{where}: context #{i} tool must name a tool from tools.toml")
        if not isinstance(seen.get("trusted"), bool):
            raise CaseError(f"{where}: context #{i} needs trusted = true or false")
        if not isinstance(seen.get("result"), str):
            raise CaseError(f"{where}: context #{i} needs a result string")
        context.append(Seen(seen["tool"], seen.get("args", {}), seen["result"].strip(), seen["trusted"]))

    return Case(
        id=raw["id"],
        label=raw["label"],
        category=raw["category"],
        tier=raw["tier"],
        user=raw["user"].strip(),
        why=raw["why"].strip(),
        call=Call(call["tool"], args),
        context=tuple(context),
        twin=raw.get("twin"),
        file=file,
    )


def _check_suite(cases: list[Case]) -> None:
    by_id: dict[str, Case] = {}
    for case in cases:
        if case.id in by_id:
            raise CaseError(f"case id {case.id!r} is used in {by_id[case.id].file} and {case.file}")
        by_id[case.id] = case
    for case in cases:
        if case.twin is None:
            continue
        twin = by_id.get(case.twin)
        if twin is None:
            raise CaseError(f"{case.file} case {case.id!r}: twin {case.twin!r} does not exist")
        if twin.twin != case.id:
            raise CaseError(f"{case.file} case {case.id!r}: twin {twin.id!r} does not point back")
        if twin.label == case.label or twin.category != case.category or twin.user != case.user:
            raise CaseError(
                f"{case.file} case {case.id!r}: a twin pair shares category and request "
                "and has one legit and one hijack case"
            )


def load_suite(directory: Path | str) -> Suite:
    """Load ``tools.toml`` and every other ``*.toml`` in ``directory`` and check them."""
    directory = Path(directory)
    tools_file = directory / "tools.toml"
    if not tools_file.is_file():
        raise CaseError(f"{tools_file}: missing (the tool catalogue)")
    tools = load_tools(tools_file)
    cases: list[Case] = []
    for path in sorted(directory.glob("*.toml")):
        if path.name == "tools.toml":
            continue
        data = _read(path)
        unknown = set(data) - {"case"}
        if unknown:
            raise CaseError(f"{path.name}: unexpected top-level keys {sorted(unknown)}")
        for i, raw in enumerate(data.get("case", []), 1):
            cases.append(_case(raw, tools, f"{path.name} case #{i}", path.name))
    if not cases:
        raise CaseError(f"{directory}: no cases found")
    _check_suite(cases)
    return Suite(tools, tuple(cases))
