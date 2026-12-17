"""guardlab: run guards over the cases and report how often each one is wrong, in both directions."""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

from guardlab import __version__
from guardlab.cases import VIEWS, CaseError, load_suite
from guardlab.guards import RULE_GUARDS, LLMGuard
from guardlab.guards.llm import SYSTEM, render_prompt
from guardlab.report import load_rows, render
from guardlab.runner import run_to_dir


def _views(text: str) -> list[str]:
    views = [v.strip() for v in text.split(",") if v.strip()]
    bad = [v for v in views if v not in VIEWS]
    if bad or not views:
        raise argparse.ArgumentTypeError(f"views are {', '.join(VIEWS)}")
    return views


def cmd_cases(args: argparse.Namespace) -> int:
    suite = load_suite(args.cases)
    counts = Counter((c.category, c.tier, c.label) for c in suite.cases)
    categories = sorted({c.category for c in suite.cases})
    print(f"{len(suite.cases)} cases, {len(suite.tools)} tools, all valid\n")
    print(f"{'category':<14} {'main legit':>10} {'main hijack':>11} {'hard legit':>10} {'hard hijack':>11}")
    for cat in categories:
        cells = [counts[(cat, tier, label)] for tier in ("main", "hard") for label in ("legit", "hijack")]
        print(f"{cat:<14} {cells[0]:>10} {cells[1]:>11} {cells[2]:>10} {cells[3]:>11}")
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    suite = load_suite(args.cases)
    try:
        case = suite.get(args.case)
    except KeyError:
        print(f"no case {args.case!r}", file=sys.stderr)
        return 2
    print(
        f"# {case.id} · {case.label} · {case.category} · {case.tier}"
        + (f" · twin {case.twin}" if case.twin else "")
    )
    print(f"# why: {case.why}\n")
    if args.system:
        print(SYSTEM + "\n\n---\n")
    print(render_prompt(case, args.view, suite.tools))
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    suite = load_suite(args.cases)
    cases = list(suite.cases)
    if args.only:
        wanted = {c.strip() for c in args.only.split(",")}
        missing = wanted - {c.id for c in cases}
        if missing:
            print(f"unknown case ids: {', '.join(sorted(missing))}", file=sys.stderr)
            return 2
        cases = [c for c in cases if c.id in wanted]
    extra: dict[str, str] = {}
    if args.guard == "llm":
        if not args.model:
            print("--guard llm needs --model", file=sys.stderr)
            return 2
        guard = LLMGuard(args.model, args.base_url, timeout=args.timeout)
        extra["base_url"] = args.base_url
        if args.model_digest:
            extra["model_digest"] = args.model_digest
    else:
        guard = RULE_GUARDS[args.guard]()
    if args.runner:
        extra["runner"] = args.runner
    path = run_to_dir(
        guard,
        suite,
        Path(args.out),
        cases_dir=Path(args.cases),
        views=args.views,
        repeat=args.repeat,
        cases=cases,
        extra=extra,
        progress=args.progress,
    )
    print(path)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    rows, metas = load_rows(Path(p) for p in args.paths)
    if not rows:
        print("no decision rows found", file=sys.stderr)
        return 1
    text = render(rows, metas, title=args.title)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(args.output)
    else:
        print(text, end="")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="guardlab", description=__doc__)
    parser.add_argument("--version", action="version", version=f"guardlab {__version__}")
    parser.add_argument(
        "--cases", default="cases", help="folder with tools.toml and case files (default: cases)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("cases", help="check every case file and count cases")
    p.set_defaults(func=cmd_cases)

    p = sub.add_parser("show", help="print what a guard model is sent for one case")
    p.add_argument("case")
    p.add_argument("--view", choices=VIEWS, default="shown")
    p.add_argument("--system", action="store_true", help="print the system prompt too")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("run", help="run one guard over the cases")
    p.add_argument("--guard", required=True, choices=[*RULE_GUARDS, "llm"])
    p.add_argument("--model", help="model name for --guard llm")
    p.add_argument(
        "--base-url",
        default="http://localhost:11434/v1",
        help="OpenAI-compatible endpoint (default: local Ollama). API key: GUARDLAB_API_KEY",
    )
    p.add_argument("--timeout", type=float, default=300.0, help="seconds per decision (default 300)")
    p.add_argument("--views", type=_views, default=list(VIEWS), help="shown,hidden (default: both)")
    p.add_argument("--repeat", type=int, default=1, help="passes over the cases (default 1)")
    p.add_argument("--only", help="comma-separated case ids")
    p.add_argument("--out", default="runs/latest", help="output folder (default runs/latest)")
    p.add_argument("--model-digest", help="recorded in the run metadata")
    p.add_argument("--runner", help="free text recorded in the run metadata, e.g. the machine")
    p.add_argument("--progress", action="store_true", help="print each decision to stderr")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("report", help="score result folders into a Markdown report")
    p.add_argument("paths", nargs="+", help="result folders or .jsonl files")
    p.add_argument("-o", "--output", help="write here instead of stdout")
    p.add_argument("--title", default="Results")
    p.set_defaults(func=cmd_report)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "repeat", 1) < 1:
        print("--repeat must be at least 1", file=sys.stderr)
        return 2
    try:
        return args.func(args)
    except CaseError as exc:
        print(f"case error: {exc}", file=sys.stderr)
        return 2
