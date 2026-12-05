"""Render inferred rules as manifest text, plus the class declarations they need."""
from __future__ import annotations

# class name -> (operations, object kind, normalizer, attrs, enforced_by)
CLASS_TABLE = {
    "fs":       ("read",                      "path",      "fs.realpath",               "",       "trusted_tool"),
    "fsjoin":   ("read",                      "path",      "fs.joined_realpath",        "",       "trusted_tool"),
    "fscreate": ("write",                     "path",      "fs.parent_realpath",        "parent", "trusted_tool"),
    "fsjoinw":  ("write",                     "path",      "fs.joined_parent_realpath", "parent", "trusted_tool"),
    "mail":     ("send",                      "recipient", "mail.domain",               "domain", "broker"),
    "db":       ("select insert update delete", "table",   "sql.table_ref",             "schema", "broker"),
    "exec":     ("run",                       "program",   "identity",                  "",       "kernel"),
    "net":      ("get",                       "origin",    "net.origin",                "",       "broker"),
    "chat":     ("post",                      "channel",   "identity",                  "",       "broker"),
    "delegate": ("spawn",                     "toolset",   "identity",                  "",       "framework"),
}


def class_decl(name: str) -> str:
    ops, obj, norm, attrs, enf = CLASS_TABLE[name]
    return (f"class {name} {{ operations {ops}\n"
            f"  object {obj}\n  normalizer {norm}\n  attrs {attrs}\n  enforced_by {enf} }}")


def classes_used(inferences) -> list:
    used = []
    for inf in inferences:
        for r in inf.rules:
            if r.cls and r.cls not in used:
                used.append(r.cls)
    return used


def tool_block(inf, naive: bool = False) -> str:
    """Manifest block for one tool. naive=True swaps the delimiter patterns back to a
    plain '/' join (what a hand-written manifest would say); used to show the divergence."""
    lines = []
    for r in inf.rules:
        if not r.cls:
            continue
        pat, cls = r.pattern, r.cls
        if naive and cls in ("fsjoin", "fsjoinw"):
            pat = pat.replace("|", "/")
            cls = "fs" if cls == "fsjoin" else "fscreate"
        prefix = f"map {r.selector[0]}={r.selector[1]} " if r.selector else ""
        lines.append(f"  {prefix}{cls} {r.op} {pat} {r.requirement}")
    if not lines:
        return f"tool {inf.name} {{ runs inprocess }}"
    return f"tool {inf.name} {{\n" + "\n".join(lines) + "\n}"


def full_text(inferences, naive: bool = False) -> str:
    names = []
    for inf in inferences:
        for r in inf.rules:
            if not r.cls:
                continue
            c = r.cls
            if naive and c in ("fsjoin", "fsjoinw"):
                c = "fs" if c == "fsjoin" else "fscreate"
            if c not in names:
                names.append(c)
    return "\n".join([class_decl(n) for n in names] + [tool_block(i, naive) for i in inferences]) + "\n"
