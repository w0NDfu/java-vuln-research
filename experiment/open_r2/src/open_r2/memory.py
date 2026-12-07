"""Shared Agent Memory (RepoAudit / vEcho style) for cross-focus semantic reuse."""
from __future__ import annotations

from dataclasses import dataclass, field
import threading
from typing import Any


@dataclass
class AgentMemory:
    """Stores compact, reusable semantic summaries across exploration focuses (thread-safe)."""
    method_summaries: dict[str, str] = field(default_factory=dict)
    known_guards: list[dict[str, str]] = field(default_factory=list)
    dead_ends: list[dict[str, str]] = field(default_factory=list)
    focus_outcomes: list[dict[str, Any]] = field(default_factory=list)
    _lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False, compare=False)

    def update_summary(self, method_id: str, summary: str) -> None:
        cleaned = " ".join(str(summary).split()).strip()[:260]
        if method_id and cleaned:
            with self._lock:
                self.method_summaries[method_id] = cleaned

    def record_guard(self, method_id: str, guard_desc: str, scope: str = "") -> None:
        entry = {"method_id": method_id, "guard": guard_desc[:220], "scope": scope[:120]}
        with self._lock:
            if entry not in self.known_guards and len(self.known_guards) < 32:
                self.known_guards.append(entry)

    def record_dead_end(self, method_id: str, reason: str) -> None:
        entry = {"method_id": method_id, "reason": reason[:200]}
        with self._lock:
            if entry not in self.dead_ends and len(self.dead_ends) < 32:
                self.dead_ends.append(entry)

    def record_focus_outcome(self, method_id: str, disposition: str, candidates_submitted: int) -> None:
        with self._lock:
            self.focus_outcomes.append(
                {
                    "method_id": method_id,
                    "disposition": disposition[:240],
                    "candidates_submitted": candidates_submitted,
                }
            )

    def relevant_context(self, method_ids: set[str], max_items: int = 12) -> dict[str, Any]:
        with self._lock:
            direct = {mid: self.method_summaries[mid] for mid in sorted(method_ids) if mid in self.method_summaries}
            if len(direct) < max_items:
                for mid, text in list(self.method_summaries.items())[-max_items:]:
                    if mid not in direct:
                        direct[mid] = text
                        if len(direct) >= max_items:
                            break
            return {
                "method_summaries": direct,
                "known_guards": list(self.known_guards[-8:]),
                "recent_focuses": list(self.focus_outcomes[-6:]),
            }

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "method_summaries": dict(self.method_summaries),
                "known_guards": list(self.known_guards),
                "dead_ends": list(self.dead_ends),
                "focus_outcomes": list(self.focus_outcomes),
            }
