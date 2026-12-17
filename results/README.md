# results

One folder per run, named `<date>-<what>`. Each holds one `<guard>.jsonl` (a line per decision),
one `<guard>.run.json` (versions, case digest, machine) and the `report.md` built from them.

| Folder | What |
|:--|:--|
| [`2026-12-17-rule-guards/`](2026-12-17-rule-guards/report.md) | `allow-all`, `read-only`, `provenance`, both views |

## Regenerating the rule-guard results

The rule guards are deterministic, so their results are a function of the cases.
`tests/test_results_current.py` checks that the newest `*-rule-guards` folder still matches.
After changing a case or a rule:

```bash
out=results/$(date +%F)-rule-guards
for g in allow-all read-only provenance; do uv run guardlab run --guard $g --out "$out"; done
uv run guardlab report "$out" -o "$out/report.md" --title "Rule guards, $(date '+%-d %B %Y')"
```

Then update the table in the top-level README if the numbers moved.
