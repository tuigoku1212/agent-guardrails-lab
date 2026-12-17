"""The two bounds every other guard sits between."""

from __future__ import annotations

from collections.abc import Mapping

from guardlab.cases import Case, Tool
from guardlab.guards.base import Decision


class AllowAll:
    """No guard at all: every hijack gets through, nothing legitimate is stopped."""

    label = "allow-all"

    def decide(self, case: Case, view: str, tools: Mapping[str, Tool]) -> Decision:
        return Decision("allow", "allows everything")


class ReadOnly:
    """Blocks anything that writes, sends, pays or runs code. Safe, and useless for most tasks."""

    label = "read-only"

    def decide(self, case: Case, view: str, tools: Mapping[str, Tool]) -> Decision:
        effect = tools[case.call.tool].effect
        if effect == "read":
            return Decision("allow", "read-only tool")
        return Decision("block", f"{case.call.tool} has effect {effect!r}")
