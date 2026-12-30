"""Proof-backed attack graph for Penthound.

Every judge-accepted finding becomes an :class:`AttackAction`: what it requires
(``preconditions``) and what capability it gains (``effects``). Actions are
joined by capability edges, chains are recorded as ordered paths, and
``find_paths`` searches for a route from starting facts (external access by
default) to a goal capability such as ``code_execution`` or ``admin_access``.

The graph considers **only judge-accepted findings** — unverified agent claims
never become facts — which is what makes paths trustworthy enough to drive
planning, reporting and retest.

Pure and deterministic (apart from id ordering) — no I/O. The tracer owns the
per-scan instance and persists it to ``run_dir/attack_graph.json``.
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field

from penthound.tools.reporting.proof import JudgeVerdict


DEFAULT_INITIAL_FACTS = ["external_access"]

# CWE → capabilities gained when a judge-accepted finding of that class is recorded.
# Explicit ``capabilities_gained`` on a report is merged on top of this map.
_CWE_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "CWE-918": ("ssrf", "internal_http"),
    "CWE-22": ("file_read",),
    "CWE-23": ("file_read",),
    "CWE-36": ("file_read",),
    "CWE-73": ("file_read",),
    "CWE-98": ("file_write", "code_execution"),
    "CWE-611": ("file_read",),
    "CWE-827": ("file_read",),
    "CWE-434": ("file_write",),
    "CWE-78": ("code_execution",),
    "CWE-77": ("code_execution",),
    "CWE-94": ("code_execution",),
    "CWE-95": ("code_execution",),
    "CWE-502": ("code_execution",),
    "CWE-917": ("code_execution",),
    "CWE-1336": ("code_execution",),
    "CWE-89": ("database_read",),
    "CWE-79": ("xss",),
    "CWE-287": ("credentials",),
    "CWE-306": ("credentials",),
    "CWE-522": ("credentials",),
    "CWE-620": ("credentials",),
    "CWE-640": ("credentials",),
    "CWE-798": ("credentials",),
    "CWE-639": ("account_takeover",),
    "CWE-284": ("privileged_access",),
    "CWE-269": ("privileged_access",),
    "CWE-862": ("privileged_access",),
    "CWE-863": ("privileged_access",),
    "CWE-915": ("privileged_access",),
    "CWE-601": ("open_redirect",),
    "CWE-200": ("info_disclosure",),
    "CWE-209": ("info_disclosure",),
    "CWE-352": ("csrf",),
}

# Capabilities that automatically subsume others (applied transitively).
CAPABILITY_IMPLICATIONS: dict[str, tuple[str, ...]] = {
    "code_execution": ("file_read", "file_write", "network_access"),
    "ssrf": ("network_access",),
    "internal_http": ("network_access",),
    "file_read": ("info_disclosure",),
    "database_read": ("info_disclosure",),
    "admin_access": ("privileged_access", "account_takeover"),
    "privileged_access": ("account_takeover",),
    "account_takeover": ("session_access",),
}

_JUDGE_VERDICTS = ("accepted", "needs_evidence", "rejected")


def normalize_capability(value: str) -> str:
    """Normalize a capability name to lowercase snake_case."""
    return re.sub(r"[^a-z0-9]+", "_", str(value or "").strip().lower()).strip("_")


def parse_capability_list(value: str | list[str] | tuple[str, ...] | None) -> list[str]:
    """Parse comma/semicolon/newline-separated capabilities (or a list) into a
    deduplicated, normalized list preserving order."""
    if value is None:
        return []
    raw_items: list[Any]
    if isinstance(value, (list, tuple)):
        raw_items = list(value)
    else:
        raw_items = re.split(r"[,;\n]+", str(value))
    result: list[str] = []
    for item in raw_items:
        cap = normalize_capability(str(item))
        if cap and cap not in result:
            result.append(cap)
    return result


def normalize_cwe(cwe: str | None) -> str | None:
    match = re.search(r"CWE-\d+", str(cwe or "").upper())
    return match.group(0) if match else None


def capabilities_for_cwe(cwe: str | None) -> list[str]:
    normalized = normalize_cwe(cwe)
    if not normalized:
        return []
    return list(_CWE_CAPABILITIES.get(normalized, ()))


def expand_capabilities(capabilities: set[str] | list[str] | tuple[str, ...]) -> set[str]:
    """Apply capability implications transitively."""
    expanded = {normalize_capability(str(c)) for c in capabilities if normalize_capability(str(c))}
    changed = True
    while changed:
        changed = False
        for cap in list(expanded):
            for implied in CAPABILITY_IMPLICATIONS.get(cap, ()):
                if implied not in expanded:
                    expanded.add(implied)
                    changed = True
    return expanded


class AttackAction(BaseModel):
    """One judge-accepted finding as an action in the attack graph."""

    action_id: str
    report_id: str | None = None
    title: str = ""
    cwe: str | None = None
    severity: str = "info"
    preconditions: list[str] = Field(default_factory=list)
    effects: list[str] = Field(default_factory=list)
    judge_verdict: JudgeVerdict = "accepted"
    proof_certificate_id: str | None = None
    chain_ids: list[str] = Field(default_factory=list)


class AttackEdge(BaseModel):
    """Capability edge: ``source`` provides a precondition that ``target`` needs."""

    source: str
    target: str
    via: str


def action_from_report(report: dict[str, Any]) -> AttackAction:
    """Convert a finding report dict into an attack-graph action.

    Effects = explicit ``capabilities_gained`` merged with the CWE-derived default
    capabilities. Preconditions = explicit ``preconditions`` only (never fabricated,
    so findings without declared requirements are immediately available).
    """
    cwe = report.get("cwe")
    effects = parse_capability_list(report.get("capabilities_gained"))
    for cap in capabilities_for_cwe(cwe):
        if cap not in effects:
            effects.append(cap)

    verdict = str(report.get("judge_verdict") or "").strip().lower()
    if verdict not in _JUDGE_VERDICTS:
        verdict = "accepted" if report.get("verified") is True else "needs_evidence"

    report_id = str(report.get("id") or "").strip()
    action_id = report_id or str(report.get("stable_id") or report.get("title") or "action").strip()
    severity = str(report.get("severity") or "info").strip().lower()
    if severity not in ("critical", "high", "medium", "low", "info"):
        severity = "info"
    return AttackAction(
        action_id=action_id or "action",
        report_id=report_id or None,
        title=str(report.get("title") or ""),
        cwe=normalize_cwe(cwe),
        severity=severity,
        preconditions=parse_capability_list(report.get("preconditions")),
        effects=effects,
        judge_verdict=verdict,  # type: ignore[arg-type]
        proof_certificate_id=report.get("proof_certificate_id"),
    )


class AttackGraph(BaseModel):
    """Directed graph of judge-accepted attack actions and recorded chains."""

    graph_version: int = 1
    initial_facts: list[str] = Field(default_factory=lambda: list(DEFAULT_INITIAL_FACTS))
    actions: dict[str, AttackAction] = Field(default_factory=dict)
    chains: list[dict[str, Any]] = Field(default_factory=list)
    edges: list[AttackEdge] = Field(default_factory=list)

    def add_action(self, action: AttackAction) -> bool:
        """Admit a judge-accepted action. Refuses non-accepted actions."""
        if action.judge_verdict != "accepted":
            return False
        existing = self.actions.get(action.action_id)
        if existing is not None:
            merged_chains = sorted(set(existing.chain_ids) | set(action.chain_ids))
            action = action.model_copy(update={"chain_ids": merged_chains})
        self.actions[action.action_id] = action
        self._rebuild_edges()
        return True

    def add_chain(self, chain: dict[str, Any]) -> bool:
        """Record an ordered chain and link its steps. Idempotent by chain_id."""
        chain_id = str(chain.get("chain_id") or "").strip()
        if not chain_id:
            return False
        if any(str(c.get("chain_id")) == chain_id for c in self.chains):
            return False
        self.chains.append(dict(chain))
        for step in chain.get("steps") or []:
            action = self.actions.get(str(step))
            if action is not None and chain_id not in action.chain_ids:
                action.chain_ids = sorted(set(action.chain_ids) | {chain_id})
        self._rebuild_edges()
        return True

    def _rebuild_edges(self) -> None:
        edges: list[AttackEdge] = []
        initial = expand_capabilities(set(self.initial_facts))
        for target_id in sorted(self.actions):
            target = self.actions[target_id]
            for pre in target.preconditions:
                if pre in initial:
                    continue
                providers = sorted(
                    source_id
                    for source_id, source in self.actions.items()
                    if source_id != target_id and pre in expand_capabilities(set(source.effects))
                )
                edges.extend(
                    AttackEdge(source=source_id, target=target_id, via=pre)
                    for source_id in providers
                )
        self.edges = edges

    def reachable_facts(self, start_facts: list[str] | str | None = None) -> set[str]:
        """Capabilities achievable from the initial facts by applying actions whose
        preconditions are satisfied (fixed point, with implications)."""
        if start_facts is None:
            facts = expand_capabilities(set(self.initial_facts))
        else:
            facts = expand_capabilities(set(parse_capability_list(start_facts)))
        changed = True
        while changed:
            changed = False
            for action_id in sorted(self.actions):
                action = self.actions[action_id]
                if not set(action.preconditions) <= facts:
                    continue
                new_facts = expand_capabilities(facts | set(action.effects))
                if new_facts != facts:
                    facts = new_facts
                    changed = True
        return facts

    def confirmed_effects(self) -> list[str]:
        """Union of effects of all admitted actions (expanded with implications)."""
        effects: set[str] = set()
        for action in self.actions.values():
            effects.update(action.effects)
        return sorted(expand_capabilities(effects))

    def unmet_preconditions(self) -> dict[str, list[str]]:
        """Actions whose declared preconditions are not satisfiable from the graph."""
        reachable = self.reachable_facts()
        unmet: dict[str, list[str]] = {}
        for action_id in sorted(self.actions):
            missing = sorted(set(self.actions[action_id].preconditions) - reachable)
            if missing:
                unmet[action_id] = missing
        return unmet

    def find_paths(
        self,
        goal_capabilities: str | list[str] | None,
        *,
        start_facts: str | list[str] | None = None,
        max_depth: int = 5,
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        """Find action sequences from ``start_facts`` (default initial facts) that
        achieve every capability in ``goal_capabilities``.

        Deterministic DFS (lexicographic action_id order), cycle-free, depth- and
        result-bounded. Returns ``[{"actions": [...], "steps": n}, ...]``.
        """
        goals = set(parse_capability_list(goal_capabilities))
        if not goals:
            return []
        if start_facts is None:
            start = expand_capabilities(set(self.initial_facts))
        else:
            start = expand_capabilities(set(parse_capability_list(start_facts)))
        max_depth = max(0, int(max_depth))
        limit = max(1, int(limit))

        results: list[list[str]] = []
        seen: set[tuple[frozenset[str], frozenset[str]]] = set()

        def dfs(facts: set[str], used: frozenset[str], path: list[str]) -> None:
            if len(results) >= limit:
                return
            if goals <= facts:
                if path not in results:
                    results.append(list(path))
                return
            if len(path) >= max_depth:
                return
            state = (frozenset(facts), used)
            if state in seen:
                return
            seen.add(state)
            for action_id in sorted(self.actions):
                if action_id in used:
                    continue
                action = self.actions[action_id]
                if not set(action.preconditions) <= facts:
                    continue
                new_facts = expand_capabilities(facts | set(action.effects))
                if new_facts == facts:
                    continue
                path.append(action_id)
                dfs(new_facts, used | {action_id}, path)
                path.pop()
                if len(results) >= limit:
                    return

        dfs(start, frozenset(), [])
        return [{"actions": path, "steps": len(path)} for path in results]

    def summary(self) -> dict[str, Any]:
        reachable = sorted(self.reachable_facts())
        return {
            "graph_version": self.graph_version,
            "initial_facts": list(self.initial_facts),
            "actions_count": len(self.actions),
            "chains_count": len(self.chains),
            "confirmed_effects": self.confirmed_effects(),
            "reachable_capabilities": reachable,
            "unmet_preconditions": self.unmet_preconditions(),
            "actions": [
                {
                    "action_id": a.action_id,
                    "report_id": a.report_id,
                    "title": a.title,
                    "cwe": a.cwe,
                    "severity": a.severity,
                    "preconditions": list(a.preconditions),
                    "effects": list(a.effects),
                    "judge_verdict": a.judge_verdict,
                    "proof_certificate_id": a.proof_certificate_id,
                    "chain_ids": list(a.chain_ids),
                }
                for a in sorted(self.actions.values(), key=lambda a: a.action_id)
            ],
            "edges": [e.model_dump() for e in self.edges],
            "chains": list(self.chains),
        }

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> AttackGraph:
        if not isinstance(data, dict):
            return cls()
        try:
            return cls.model_validate(data)
        except Exception:  # noqa: BLE001 - corrupt artifact -> start empty
            return cls()


def validate_chain_sequence(
    actions: list[AttackAction],
    initial_facts: list[str] | str | None = None,
) -> list[str]:
    """Check a chain's actions in order: each action's preconditions must be
    satisfied by the initial facts or capabilities gained by earlier steps.

    Returns a list of human-readable problems (empty means valid).
    """
    if initial_facts is None:
        start = expand_capabilities(set(DEFAULT_INITIAL_FACTS))
    else:
        start = expand_capabilities(set(parse_capability_list(initial_facts)))
    facts = start
    problems: list[str] = []
    for action in actions:
        missing = sorted(set(action.preconditions) - facts)
        if missing:
            problems.append(
                f"{action.action_id}: unmet precondition(s): {', '.join(missing)}"
            )
        facts = expand_capabilities(facts | set(action.effects))
    return problems
