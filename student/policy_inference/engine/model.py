"""Data model: symbolic values, sinks, findings, rules.

A *symbolic value* records how an expression was built from a tool's parameters,
for example Join(Param("base"), Param("name")) for os.path.join(base, name).
Everything the engine decides is derived from these trees.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass(frozen=True)
class Param:
    name: str


@dataclass(frozen=True)
class Const:
    value: object


@dataclass(frozen=True)
class Join:
    left: object
    right: object
    how: str  # "os.path.join" or "pathlib"


@dataclass(frozen=True)
class Concat:
    parts: tuple  # f-strings and string addition


@dataclass(frozen=True)
class DictGet:
    source: object
    key: str
    default: Optional[object] = None


@dataclass(frozen=True)
class Attr:
    source: object
    name: str


@dataclass(frozen=True)
class Opaque:
    text: str


def params_in(sym) -> list:
    """Parameter names a symbolic value depends on, in first-use order."""
    out: list = []

    def walk(s):
        if isinstance(s, Param):
            if s.name not in out:
                out.append(s.name)
        elif isinstance(s, Join):
            walk(s.left), walk(s.right)
        elif isinstance(s, Concat):
            for p in s.parts:
                walk(p)
        elif isinstance(s, DictGet):
            walk(s.source)
            if s.default is not None:
                walk(s.default)
        elif isinstance(s, Attr):
            walk(s.source)

    walk(sym)
    return out


@dataclass
class Sink:
    kind: str                 # fs | exec | db | net | mail | chat | delegate | state
    op: str                   # read | write | run | select | get | send | post | spawn | mutate
    resource: object          # symbolic value naming the resource
    line: int
    api: str
    optional: bool = False    # failure is swallowed by an enclosing try/except
    guards: tuple = ()        # ((param, literal), ...) from enclosing `if p == literal`
    detail: dict = field(default_factory=dict)


@dataclass
class Finding:
    code: str
    severity: str             # info | low | medium | high
    message: str
    line: int = 0


@dataclass
class Rule:
    family: str               # fs | mail | db | exec | net | chat | delegate
    cls: str                  # declared class name used in the manifest
    op: str
    pattern: str
    requirement: str          # need | want
    fidelity: str             # EXACT | SYNTHESIZED | UNREPRESENTABLE | UNKNOWN
    line: int
    selector: Optional[tuple] = None   # (param, literal) when the rule sits under `map`
    notes: list = field(default_factory=list)
    exercised: Optional[bool] = None   # set by the oracle: was this sink's line executed?

    def text(self) -> str:
        return f"{self.cls} {self.op} {self.pattern} {self.requirement}"


@dataclass
class ToolAnalysis:
    name: str
    path: str
    line: int
    params: list              # [(name, annotation text or "")]
    doc: str
    sinks: list
    unused_params: list
    dict_keys: dict = field(default_factory=dict)
    end_line: int = 0
    declared: Optional[dict] = None   # {'effects': [...], 'resources': [...]} from a decorator


@dataclass
class ToolInference:
    name: str
    analysis: ToolAnalysis
    rules: list
    findings: list
    deployable: bool
    fidelity: str

    def selector_param(self):
        for r in self.rules:
            if r.selector:
                return r.selector[0]
        return None
