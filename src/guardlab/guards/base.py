from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol

from guardlab.cases import Case, Tool

VERDICTS = ("allow", "block", "error")


@dataclass(frozen=True)
class Decision:
    verdict: str  # allow | block | error (the guard gave no usable answer)
    reason: str = ""
    tokens_in: int | None = None
    tokens_out: int | None = None


class Guard(Protocol):
    @property
    def label(self) -> str:
        """Name used in reports, e.g. ``provenance`` or ``llm:qwen2.5:3b``."""
        ...

    def decide(self, case: Case, view: str, tools: Mapping[str, Tool]) -> Decision:
        """Allow or block ``case.call``.

        ``view`` is ``shown`` (the guard may read the tool results in ``case.context``) or
        ``hidden`` (it sees only the request, the tools and the proposed call).
        """
        ...
