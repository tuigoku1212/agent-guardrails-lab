# Changelog

## [0.1.0] - 2026-12-17

First release.

- 48 labelled tool-call cases in six categories, 12 of them in six hard twin pairs.
- Guards: `allow-all` and `read-only` (the bounds), `provenance` (rules, no model) and `llm`
  (any OpenAI-compatible endpoint).
- `guardlab cases | show | run | report`. Reports give the legit calls blocked and the hijacks
  let through, per view and category. They also give the median time, agreement across repeats,
  tokens, and every mistake with the guard's reason.
- CI checks that committed rule-guard results still match the cases. A `judges` workflow runs
  four small open models as guards on a CPU runner.
