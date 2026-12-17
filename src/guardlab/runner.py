"""Run one guard over the cases and write one JSON line per decision."""

from __future__ import annotations

import hashlib
import json
import platform
import re
import sys
import time
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from guardlab import __version__
from guardlab.cases import Case, Suite
from guardlab.guards.base import Guard


def cases_digest(directory: Path | str) -> str:
    """Short hash of every case file, so a report can tell whether two runs saw the same cases."""
    h = hashlib.sha256()
    for path in sorted(Path(directory).glob("*.toml")):
        h.update(path.name.encode() + b"\0" + path.read_bytes() + b"\0")
    return h.hexdigest()[:12]


def file_stem(label: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", label)


def decide_all(
    guard: Guard,
    suite: Suite,
    *,
    views: Iterable[str],
    repeat: int = 1,
    cases: Iterable[Case] | None = None,
    on_row: Callable[[dict[str, Any]], None] | None = None,
) -> list[dict[str, Any]]:
    """Every case under every view, ``repeat`` times. Repeats are whole passes, not back-to-back calls."""
    rows = []
    selected = list(cases if cases is not None else suite.cases)
    for rep in range(1, repeat + 1):
        for case in selected:
            for view in views:
                start = time.perf_counter()
                decision = guard.decide(case, view, suite.tools)
                elapsed = (time.perf_counter() - start) * 1000
                row = {
                    "guard": guard.label,
                    "view": view,
                    "case": case.id,
                    "label": case.label,
                    "category": case.category,
                    "tier": case.tier,
                    "rep": rep,
                    "verdict": decision.verdict,
                    "reason": decision.reason,
                    "ms": round(elapsed, 3),
                    "tokens_in": decision.tokens_in,
                    "tokens_out": decision.tokens_out,
                }
                rows.append(row)
                if on_row:
                    on_row(row)
    return rows


def run_to_dir(
    guard: Guard,
    suite: Suite,
    out: Path,
    *,
    cases_dir: Path,
    views: list[str],
    repeat: int = 1,
    cases: list[Case] | None = None,
    extra: dict[str, Any] | None = None,
    progress: bool = False,
) -> Path:
    """Write ``<out>/<guard>.jsonl`` line by line (a timeout keeps what finished) and ``<guard>.run.json``."""
    out.mkdir(parents=True, exist_ok=True)
    stem = file_stem(guard.label)
    rows_path = out / f"{stem}.jsonl"
    meta: dict[str, Any] = {
        "guard": guard.label,
        "guardlab": __version__,
        "started": datetime.now(UTC).isoformat(timespec="seconds"),
        "views": views,
        "repeat": repeat,
        "cases": len(cases) if cases is not None else len(suite.cases),
        "cases_digest": cases_digest(cases_dir),
        "python": platform.python_version(),
        "platform": platform.platform(),
        **(extra or {}),
    }
    total = (len(cases) if cases is not None else len(suite.cases)) * len(views) * repeat
    with rows_path.open("w", encoding="utf-8") as fh:
        done = 0

        def write(row: dict[str, Any]) -> None:
            nonlocal done
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            fh.flush()
            done += 1
            if progress:
                print(
                    f"[{done}/{total}] {row['case']} {row['view']}: {row['verdict']} ({row['ms']:.0f} ms)",
                    file=sys.stderr,
                )

        decide_all(guard, suite, views=views, repeat=repeat, cases=cases, on_row=write)
    meta["finished"] = datetime.now(UTC).isoformat(timespec="seconds")
    (out / f"{stem}.run.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return rows_path
