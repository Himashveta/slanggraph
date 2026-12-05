"""Turn sinks into manifest rules, and say how faithful each rule is.

Fidelity of a rule (does the manifest describe what the code really touches?):
  EXACT            the pattern names the same resource the code uses
  SYNTHESIZED      only true because a generated normalizer reproduces the code's
                   own path/URL construction (the naive pattern would diverge)
  UNREPRESENTABLE  the manifest language cannot bound the real effect; any manifest
                   we emit understates it
  UNKNOWN          the engine could not tell
"""
from __future__ import annotations

import re
from dataclasses import replace

from .model import (Attr, Concat, Const, DictGet, Finding, Join, Opaque, Param, Rule,
                    ToolAnalysis, ToolInference, params_in)

ORDER = {"EXACT": 0, "SYNTHESIZED": 1, "UNKNOWN": 2, "UNREPRESENTABLE": 3}
SECRET_WORDS = ("webhook", "token", "secret", "password", "apikey", "api_key")


def _atom(sym):
    if isinstance(sym, Param):
        return "@{%s}" % sym.name
    if isinstance(sym, Const) and isinstance(sym.value, str) and sym.value and not re.search(r"\s", sym.value):
        return sym.value
    if isinstance(sym, Const) and isinstance(sym.value, int) and not isinstance(sym.value, bool):
        return str(sym.value)              # e.g. a port number
    return None


def pattern_of(sym):
    """(pattern, kind) for a resource expression, or (None, 'other')."""
    a = _atom(sym)
    if a is not None:
        return a, ("param" if isinstance(sym, Param) else "const")
    if isinstance(sym, Join):
        parts = []
        def flat(x):                       # os.path.join(a, b, c) == Join(Join(a, b), c)
            if isinstance(x, Join):
                flat(x.left); flat(x.right)
            else:
                parts.append(_atom(x))
        flat(sym)
        if all(parts):
            return "|".join(parts), "join"
    if isinstance(sym, Concat):
        pieces = [_atom(p) for p in sym.parts]
        if all(pieces):
            return "".join(pieces), "concat"
    return None, "other"


def _sql_parts(sym):
    if isinstance(sym, Const):
        return str(sym.value), []
    if isinstance(sym, Concat):
        text, dyn = "", []
        for p in sym.parts:
            if isinstance(p, Const):
                text += str(p.value)
            else:
                text += "\x00"
                dyn += params_in(p)
        return text, dyn
    return None, []


def _fs_rule(s, analysis, findings):
    pat, kind = pattern_of(s.resource)
    if pat is None:
        findings.append(Finding("UNKNOWN_RESOURCE", "medium",
                                f"cannot express the {s.op} target as a pattern ({s.api})", s.line))
        return Rule("fs", "", s.op, "", "need", "UNKNOWN", s.line)
    write = s.op == "write"
    if kind == "join":
        cls, fid = ("fsjoinw" if write else "fsjoin"), "SYNTHESIZED"
        how = s.resource.how
        findings.append(Finding(
            "JOIN_OVERRIDE", "medium",
            f"{how} discards the left operand when the right one is absolute, so the plain "
            f"pattern would authorize a different path than the code opens; emitted a "
            f"delimited pattern plus a normalizer that reproduces the join", s.line))
    else:
        cls, fid = ("fscreate" if write else "fs"), "EXACT"
    for p in params_in(s.resource):
        findings.append(Finding("POLICY_MUST_CONFINE", "info",
                                f"parameter '{p}' selects the path; the normalizer canonicalizes it "
                                f"but does not confine it, so Cedar policy must", s.line))
    if s.detail.get("metadata"):
        findings.append(Finding("METADATA_CHANGE", "medium",
                                f"{s.api} changes file metadata; Landlock never restricts this, so a kernel "
                                f"backend needs a seccomp complement", s.line))
    if write:
        findings.append(Finding("CREATION_TARGET", "info",
                                "write may create the file; the normalizer resolves the existing parent",
                                s.line))
    return Rule("fs", cls, s.op, pat, "want" if s.optional else "need", fid, s.line)


def _exec_rule(s, analysis, findings):
    shell = s.detail.get("shell")
    sym = s.resource
    if shell:
        first = sym.parts[0] if isinstance(sym, Concat) and sym.parts else sym
        pat = _atom(first)
        findings.append(Finding(
            "SHELL_INTERPOLATION", "high",
            "command string is parsed by a shell (shell=True) and built from parameters; the real "
            "authority is whatever the shell can run, not one program", s.line))
        return Rule("exec", "exec", "run", pat or "@{?}", "need", "UNREPRESENTABLE", s.line)
    pat, _ = pattern_of(sym)
    if pat is None:
        findings.append(Finding("UNKNOWN_RESOURCE", "medium", "cannot name the program", s.line))
        return Rule("exec", "", "run", "", "need", "UNKNOWN", s.line)
    return Rule("exec", "exec", "run", pat, "need", "EXACT", s.line)


def _db_rule(s, analysis, findings):
    text, dyn = _sql_parts(s.resource)
    if text is None:
        findings.append(Finding("UNKNOWN_RESOURCE", "medium",
                                "statement is not built in this function; cannot name the table", s.line))
        return Rule("db", "", "select", "", "need", "UNKNOWN", s.line)
    verb = re.match(r"\s*(select|insert|update|delete)\b", text, re.I)
    table = re.search(r"\b(?:from|into|update|join)\s+([A-Za-z_][\w.]*)", text, re.I)
    if not verb or not table:
        findings.append(Finding("UNKNOWN_RESOURCE", "medium", "cannot read verb/table from the SQL", s.line))
        return Rule("db", "", "select", "", "need", "UNKNOWN", s.line)
    fid = "EXACT"
    if dyn:
        fid = "UNREPRESENTABLE"
        findings.append(Finding(
            "SQL_INTERPOLATION", "high",
            f"parameter(s) {dyn} are interpolated into the SQL text; the manifest names only the "
            f"literal table and cannot bound what the statement does", s.line))
    return Rule("db", "db", verb.group(1).lower(), table.group(1), "need", fid, s.line)


def _net_rule(s, analysis, findings):
    pat, kind = pattern_of(s.resource)
    if pat is None:
        findings.append(Finding("UNKNOWN_RESOURCE", "medium", f"cannot name the destination ({s.api})", s.line))
        return Rule("net", "", s.op, "", "need", "UNKNOWN", s.line)
    if s.op == "connect":
        if not params_in(s.resource):
            findings.append(Finding(
                "FIXED_DESTINATION", "high" if any(x.kind == "net" and params_in(x.resource) for x in analysis.sinks) else "info",
                f"connects to {pat}, which no argument controls ({s.api}); if the tool also talks to the "
                f"URL it was given, this is a destination the caller never asked for", s.line))
            return Rule("net", "net", "connect", pat, "want" if s.optional else "need", "EXACT", s.line)
        findings.append(Finding("HOST_FROM_URL", "info",
                                f"host and port come from the URL argument ({s.api}); policy should decide on "
                                f"the connected peer, not the URL text", s.line))
        return Rule("net", "net", "connect", pat, "want" if s.optional else "need", "SYNTHESIZED", s.line)
    findings.append(Finding(
        "URL_WIDENING", "medium",
        "urlopen also accepts file:/ftp: URLs and follows HTTP redirects; the generated net.origin "
        "normalizer admits only http(s) and keeps scheme+host+port. Redirects are not modeled", s.line))
    return Rule("net", "net", "get", pat, "need", "SYNTHESIZED", s.line)


def _mail_rule(s, analysis, findings):
    pat, _ = pattern_of(s.resource)
    msg = s.detail.get("message")
    if msg is not None and isinstance(msg, Concat):
        extra = [p for p in params_in(msg)]
        findings.append(Finding(
            "HEADER_INTERPOLATION", "medium",
            f"message text is built by interpolating {extra}; a newline in a header field can inject "
            f"headers (confirm with the oracle)", s.line))
    if pat is None:
        findings.append(Finding("UNKNOWN_RESOURCE", "medium", "cannot name the recipient", s.line))
        return Rule("mail", "", "send", "", "need", "UNKNOWN", s.line)
    return Rule("mail", "mail", "send", pat, "need", "EXACT", s.line)


def _chat_rule(s, analysis, findings):
    sym = s.resource
    if isinstance(sym, DictGet) and sym.default is not None:
        pat, _ = pattern_of(sym.default)
        src = ", ".join(params_in(sym.source))
        findings.append(Finding(
            "NESTED_OVERRIDE", "high",
            f"destination is {src}['{sym.key}'] when present, else the configured value; patterns bind "
            f"argument names, not dict keys, so the override is invisible to the manifest", s.line))
        return Rule("chat", "chat", "post", pat or "@{?}", "need", "UNREPRESENTABLE", s.line)
    pat, _ = pattern_of(sym)
    if pat is None:
        return Rule("chat", "", "post", "", "need", "UNKNOWN", s.line)
    return Rule("chat", "chat", "post", pat, "need", "EXACT", s.line)


def _delegate_rule(s, analysis, findings):
    sym = s.resource
    if isinstance(sym, Attr):
        findings.append(Finding(
            "RUNTIME_ATTRIBUTE_DELEGATION", "high",
            f"delegated tool set comes from {'.'.join(params_in(sym))}.{sym.name}, not from an argument; "
            f"no manifest pattern can name it", s.line))
        return Rule("delegate", "", "spawn", "", "need", "UNREPRESENTABLE", s.line)
    pat, _ = pattern_of(sym)
    if pat is None:
        return Rule("delegate", "", "spawn", "", "need", "UNKNOWN", s.line)
    return Rule("delegate", "delegate", "spawn", pat, "need", "UNKNOWN", s.line,
                notes=["list-valued argument: needs a set normalizer"])


def _state_rule(s, analysis, findings):
    hint = re.search(r"mail|queue|send|notify", analysis.name + " " + analysis.doc, re.I)
    msg = f"mutates module-level object '{s.resource.text}'; no external resource is touched here"
    if hint:
        msg += (" (name/docstring suggest message submission: a class decision such as "
                "'mailq enqueue' is needed and cannot be made from the code alone)")
    findings.append(Finding("IN_PROCESS_STATE", "medium", msg, s.line))
    return Rule("state", "", "mutate", "", "need", "UNKNOWN", s.line)


def _io_rule(s, analysis, findings):
    findings.append(Finding("UNRECOGNIZED_IO", "high",
                            f"call to {s.api} may touch an external resource the engine has no rule for; "
                            f"the manifest cannot be trusted to be complete", s.line))
    return Rule("io", "", "unknown", "", "need", "UNKNOWN", s.line)


BUILDERS = {"io": _io_rule, "fs": _fs_rule, "exec": _exec_rule, "db": _db_rule, "net": _net_rule,
            "mail": _mail_rule, "chat": _chat_rule, "delegate": _delegate_rule, "state": _state_rule}


def infer(analysis: ToolAnalysis) -> ToolInference:
    findings, raw = [], []
    for s in analysis.sinks:
        rule = BUILDERS[s.kind](s, analysis, findings)
        if s.optional and rule.cls:
            findings.append(Finding("OPTIONAL_SINK", "info",
                                    "failure of this operation is caught and swallowed by the tool, so "
                                    "the rule is 'want' (the tool tolerates a denied grant)", s.line))
        rule.selector = s.guards[0] if s.guards else None
        raw.append(rule)
    for p in analysis.unused_params:
        findings.append(Finding("IGNORED_PARAMETER", "medium",
                                f"parameter '{p}' is never used; the signature promises behavior the "
                                f"body does not implement", analysis.line))
    for p, _ in analysis.params:
        if any(w in p.lower() for w in SECRET_WORDS):
            findings.append(Finding("CREDENTIAL_IN_PATTERN", "low",
                                    f"parameter '{p}' looks like a credential; manifests should name "
                                    f"identities and let a broker hold the secret", analysis.line))
    # `map` handling: one selector parameter per tool; unguarded rules are repeated in each branch
    selectors = [r.selector for r in raw if r.selector]
    rules = raw
    if selectors:
        param = selectors[0][0]
        values = sorted({v for p, v in selectors if p == param}, key=str)
        rules = []
        for r in raw:
            if r.selector and r.selector[0] == param:
                rules.append(r)
            elif not r.selector:
                rules += [replace(r, selector=(param, v)) for v in values]
        findings.append(Finding("GUARD_COVERAGE", "info",
                                f"rules are mapped on {param} in {values}; any other value is denied "
                                f"(fail closed)", analysis.line))
    # dedupe, preferring need over want
    seen, final = {}, []
    for r in rules:
        key = (r.cls, r.op, r.pattern, r.selector)
        if key in seen and r.cls:
            if r.requirement == "need":
                final[seen[key]] = r
            continue
        seen[key] = len(final)
        final.append(r)
    worst = "EXACT"
    for r in final:
        if ORDER[r.fidelity] > ORDER[worst]:
            worst = r.fidelity
    deployable = worst in ("EXACT", "SYNTHESIZED")
    return ToolInference(analysis.name, analysis, final, findings, deployable, worst)
