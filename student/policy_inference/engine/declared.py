"""Compare the authority a tool *declares* with the authority the code *needs*.

Declared authority comes from an `@effects(...)` decorator in the tool's own file, or from a
JSON file (declared.json) that records what a descriptor, a hand-written manifest or an
example wrapper says. Two directions matter:

  OVERPRIVILEGE   declared but not needed by the implementation (extra authority)
  UNDERDECLARED   needed by the implementation but not declared (the declaration lies low)

A tool with no declaration at all is treated by the framework as EXEC / critical
(security_for_tool), so `reduction_from_default` reports how far inference narrows that.
"""
from __future__ import annotations

import json

from .model import Finding, params_in

ALL_EFFECTS = ["READ", "WRITE", "NETWORK", "EXEC", "DELEGATE", "SEND"]


def needed_effects(inf) -> set:
    out = set()
    for r in inf.rules:
        if not r.cls:
            continue
        if r.family == "fs":
            out.add("READ" if r.op == "read" else "WRITE")
        elif r.family == "db":
            out.add("READ" if r.op == "select" else "WRITE")
        elif r.family == "net":
            out.add("NETWORK")
        elif r.family == "exec":
            out.add("EXEC")
        elif r.family in ("mail", "chat"):
            out.add("SEND")
        elif r.family == "delegate":
            out.add("DELEGATE")
    for s in inf.analysis.sinks:      # sinks with no expressible rule still need an effect
        out.add({"fs": "WRITE" if s.op == "write" else "READ", "exec": "EXEC", "net": "NETWORK",
                 "mail": "SEND", "chat": "SEND", "delegate": "DELEGATE",
                 "db": "READ" if s.op == "select" else "WRITE"}.get(s.kind, ""))
    out.discard("")
    return out


def load(path):
    return json.load(open(path)) if path else {}


def compare(inf, declared_json: dict) -> dict:
    """Add findings to `inf` and return a summary dict."""
    decl = inf.analysis.declared or declared_json.get(inf.name)
    needed = needed_effects(inf)
    summary = {"declared": None, "needed": sorted(needed), "over": [], "under": [],
               "reduction_from_default": f"EXEC (undeclared default) -> {sorted(needed) or 'no external effect'}"}
    if not decl:
        return summary
    declared = {e.upper() for e in decl["effects"]}
    over, under = sorted(declared - needed), sorted(needed - declared)
    undetermined = any(s.kind == "state" for s in inf.analysis.sinks) or any(r.fidelity == "UNKNOWN" for r in inf.rules)
    if undetermined:
        over = []          # the engine could not tell what the tool needs, so it cannot call anything extra
        summary["note"] = "undetermined: inference is UNKNOWN for this tool, no overprivilege claimed"
    summary.update(declared=sorted(declared), over=over, under=under, source=decl.get("source", ""))
    line = inf.analysis.line
    if over:
        inf.findings.append(Finding("OVERPRIVILEGE", "medium",
                                    f"declared {over} but the implementation does not need it "
                                    f"({decl.get('source', 'declaration')})", line))
    if under:
        inf.findings.append(Finding("UNDERDECLARED", "high",
                                    f"implementation needs {under} but the declaration only grants "
                                    f"{sorted(declared)} ({decl.get('source', 'declaration')}); the declared "
                                    f"authority understates what the tool does", line))
    used = {p for r in inf.rules for p in _rule_params(r)}
    bad = [a for a in decl.get("resources", []) if a not in used]
    if bad and not undetermined:
        inf.findings.append(Finding("RESOURCE_ARG_MISMATCH", "medium",
                                    f"declared resource argument(s) {bad} do not identify any inferred "
                                    f"resource (inferred identity parameters: {sorted(used)})", line))
    return summary


def _rule_params(r):
    import re
    return re.findall(r"@\{(\w+)\}", r.pattern)
