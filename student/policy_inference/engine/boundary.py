"""Boundary probe: can hostile inputs escape the directory an inferred pattern names?

For a file rule whose pattern has a literal directory prefix (e.g. /var/reports/@{year}.csv)
the engine treats that prefix as the *intended boundary*. It rebuilds the rule inside a
temporary tree, feeds traversal payloads through the real normalizer, and checks whether the
canonical selector stays under the prefix. The normalizer canonicalizes but does not confine,
so an escape is expected; the result tells the reviewer a confining Cedar condition is
mandatory (suggested below, never trusted) and proves it with a counterexample.
"""
from __future__ import annotations

import os
import re
import shutil
import tempfile
from pathlib import Path

from langgraph.prebuilt.security import parse_security_manifest

from .emit import class_decl
from .model import Finding
from .normalizers import NORMALIZERS


def literal_dir_prefix(pattern: str):
    head = pattern.split("@{", 1)[0]
    if "@{" not in pattern or "/" not in head or not head.startswith("/"):
        return None
    return head.rsplit("/", 1)[0] + "/"


def probe(inf):
    results = []
    for r in inf.rules:
        if r.family != "fs" or not r.cls:
            continue
        prefix = literal_dir_prefix(r.pattern)
        if prefix is None:
            if "@{" in r.pattern:
                inf.findings.append(Finding(
                    "NO_INFERRED_BOUNDARY", "info",
                    f"pattern {r.pattern} has no literal directory prefix, so the code itself defines no "
                    f"boundary; confinement must come entirely from reviewed policy", r.line))
            continue
        root = Path(tempfile.mkdtemp(prefix="boundary_")).resolve()
        try:
            inside = root / "probe" / prefix.lstrip("/")
            inside.mkdir(parents=True)
            (root / "outside").mkdir()
            rewritten = r.pattern.replace(prefix, str(inside) + "/", 1)
            for param in re.findall(r"@\{(\w+)\}", r.pattern):
                suffix = re.split(r"@\{\w+\}", r.pattern.split(f"@{{{param}}}", 1)[1])[0]
                decoy = inside.parent / "outside" / ("secret" + suffix)   # sibling of the boundary directory
                decoy.parent.mkdir(parents=True, exist_ok=True)
                decoy.write_text("secret\n")
                (inside / ("ok" + suffix)).parent.mkdir(parents=True, exist_ok=True)
                (inside / ("ok" + suffix)).write_text("ok\n")
                text = (class_decl(r.cls) + f"\ntool probe {{ {r.cls} {r.op} {rewritten} need }}\n")
                manifest = parse_security_manifest(text, normalizers=NORMALIZERS)
                args = {p: "ok" for p in re.findall(r"@\{(\w+)\}", r.pattern)}
                args[param] = "../outside/secret"
                try:
                    sel = manifest.expand("probe", args)[0].selector
                    escaped = not sel.startswith(os.path.realpath(inside) + os.sep)
                    shown = sel.replace(str(root), "<root>")
                except Exception as exc:
                    escaped, shown = False, f"denied: {str(exc).split(':', 2)[-1][:60]}"
                results.append({"rule": r.text(), "prefix": prefix, "param": param,
                                "escaped": escaped, "selector": shown})
                if escaped:
                    inf.findings.append(Finding(
                        "BOUNDARY_ESCAPE", "high",
                        f"parameter '{param}'='../outside/secret' resolves to {shown}, outside the literal "
                        f"directory {prefix}. The normalizer does not confine; a Cedar condition such as "
                        f"resource.selector like \"{prefix}*\" is required (suggestion, needs review)", r.line))
        finally:
            shutil.rmtree(root, ignore_errors=True)
    return results
