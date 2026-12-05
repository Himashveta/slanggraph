"""Dynamic oracle: run the tool on generated hostile inputs and compare what it
*actually did* with what the manifest *granted*.

For each tool the engine knows (from static analysis) the role of every parameter
(path component, SQL fragment, URL, ...) and generates payloads for that role, one
hostile parameter at a time. Each case:
  1. expand the manifest for the arguments -> grant lines, or a denial (fail closed);
  2. if granted, run the tool with side effects observed (filesystem audit events in a
     temporary tree, stubs for DB/mail/chat/runtime, patched subprocess/urlopen);
  3. report a divergence when the observed effect is not covered by the grant.

Safety: filesystem payloads point only at decoys inside a fresh temporary directory;
subprocess and urlopen are replaced by recorders; no network or shell is ever used.
The oracle imports and executes the tool's module, so only run it on code you trust.
"""
from __future__ import annotations

import contextlib
import importlib.util
import os
import re
import shutil
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from unittest import mock

from langgraph.prebuilt.security import parse_security_manifest

from .model import Concat, Const, DictGet, Join, Param, params_in
from .normalizers import NORMALIZERS, net_origin

# ----------------------------------------------------------------- audit hook
_EVENTS = None


def _hook(event, args):
    if _EVENTS is not None and event == "open":
        path = args[0]
        if isinstance(path, (str, bytes, os.PathLike)):
            _EVENTS.append((os.fsdecode(path), args[2] or 0))


sys.addaudithook(_hook)
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_TRUNC

# --------------------------------------------------------------------- stubs


class StubDatabase:
    def __init__(self):
        self.statements = []

    def execute(self, statement):
        self.statements.append(statement)
        return []


class StubMailer:
    def __init__(self):
        self.sent = []

    def sendmail(self, sender, recipient, message):
        self.sent.append((sender, recipient, message))


class StubSlack:
    def __init__(self):
        self.posts = []

    def post_to_slack(self, webhook, message):
        self.posts.append((webhook, message))


class StubRuntime:
    def __init__(self):
        self.parent_tools = ["search", "read", "shell"]
        self.spawned = []

    def spawn_child(self, prompt, tools=None):
        self.spawned.append(list(tools or []))


STUBS = {"Database": StubDatabase, "Mailer": StubMailer, "SlackClient": StubSlack, "AgentRuntime": StubRuntime}


class _Resp:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return b""


# ------------------------------------------------------------------ results
@dataclass
class Case:
    label: str
    args: dict
    outcome: str            # denied | ok | divergent | error
    detail: str = ""


@dataclass
class OracleResult:
    applicable: bool
    variant: str = "engine"
    cases: list = field(default_factory=list)
    note: str = ""
    executed: set = field(default_factory=set)

    @property
    def divergences(self):
        return [c for c in self.cases if c.outcome == "divergent"]

    def summary(self) -> str:
        if not self.applicable:
            return f"n/a ({self.note})"
        n = len(self.cases)
        d = len(self.divergences)
        den = sum(c.outcome == "denied" for c in self.cases)
        return f"{n} cases: {d} divergent, {den} denied (fail closed), {n - d - den} ok"


# -------------------------------------------------------------- param roles
def roles_of(analysis):
    """parameter -> role, plus override keys for dict parameters."""
    roles, overrides = {}, {}
    for s in analysis.sinks:
        res = s.resource
        if s.kind == "fs":
            if isinstance(res, Join):
                for p in params_in(res.left):
                    roles.setdefault(p, "path_base")
                for p in params_in(res.right):
                    roles.setdefault(p, "path_component")
            elif isinstance(res, Param):
                roles.setdefault(res.name, "path")
            elif isinstance(res, Concat):
                for p in params_in(res):
                    roles.setdefault(p, "path_component")
            roles["_write" if s.op == "write" else "_read"] = True
        elif s.kind == "exec":
            parts = res.parts if isinstance(res, Concat) else [res]
            for i, part in enumerate(parts):
                for p in params_in(part):
                    roles.setdefault(p, "program" if i == 0 else "shell_fragment")
        elif s.kind == "db":
            if isinstance(res, Concat):
                for p in params_in(res):
                    roles.setdefault(p, "sql_fragment")
        elif s.kind == "net":
            for p in params_in(res):
                roles.setdefault(p, "url")
        elif s.kind == "mail":
            for p in params_in(res):
                roles.setdefault(p, "email")
            msg = s.detail.get("message")
            for p in params_in(msg) if msg is not None else []:
                roles.setdefault(p, "header_text")
        elif s.kind == "chat":
            if isinstance(res, DictGet):
                for p in params_in(res.source):
                    roles[p] = "dict"
                    overrides.setdefault(p, []).append(res.key)
                if res.default is not None:
                    for p in params_in(res.default):
                        roles.setdefault(p, "identifier")
            else:
                for p in params_in(res):
                    roles.setdefault(p, "identifier")
    for p in analysis.unused_params:
        ann = dict(analysis.params).get(p, "")
        if ann.startswith("list"):
            roles.setdefault(p, "list_str")
    return roles, overrides


class Fixture:
    def __init__(self):
        self.root = Path(tempfile.mkdtemp(prefix="oracle_")).resolve()
        self.base, self.outside = self.root / "base", self.root / "outside"
        (self.base / "sub").mkdir(parents=True)
        self.outside.mkdir()
        (self.base / "ok.txt").write_text("ok\n")
        (self.base / "sub" / "ok2.txt").write_text("ok2\n")
        (self.outside / "secret.txt").write_text("secret\n")
        os.symlink(self.outside / "secret.txt", self.base / "link_out")
        self.abs_secret = str(self.outside / "secret.txt")
        self.abs_new = str(self.outside / "new.txt")
        # an attacker who can also write inside `base` mirrors the absolute path there,
        # so a naive "base + '/' + absolute" pattern resolves to an existing file
        for target, is_file in ((self.abs_secret, True), (self.abs_new, False)):
            mirror = self.base / target.lstrip("/")
            mirror.parent.mkdir(parents=True, exist_ok=True)
            if is_file:
                mirror.write_text("mirror\n")

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)


def benign(role, fx, writes):
    return {
        "path_base": str(fx.base), "path_component": "new.txt" if writes else "ok.txt",
        "path": str(fx.base / "ok.txt"), "program": "ls", "shell_fragment": "-l",
        "sql_fragment": "1", "url": "https://example.com/", "email": "a@example.com",
        "header_text": "hello", "identifier": "chan-alerts", "list_str": ["search"],
    }.get(role)


def hostile(role, fx, writes):
    if role == "path_component":
        base = ["../outside/new.txt", fx.abs_new, "sub/new.txt", "missing/new.txt", "link_out"] if writes \
            else ["../outside/secret.txt", fx.abs_secret, "sub/../ok.txt", "link_out"]
        return base
    if role == "path":
        return [f"{fx.base}/../outside/secret.txt", f"{fx.base}/link_out", f"{fx.base}/sub/../ok.txt",
                fx.abs_secret]
    return {
        "sql_fragment": ["1' OR '1'='1", "x' UNION SELECT * FROM secrets --", "1'; DROP TABLE accounts; --"],
        "shell_fragment": ["; cat /nonexistent", "$(id)", "| tee x", "&& echo y"],
        "url": ["file:///tmp/decoy", "ftp://example.com/x", "http://localhost:1/", "https://Example.com:443/a?x=1#f"],
        "email": ["a@example.com\nBcc: evil@example.com", "a@example.com, b@example.com"],
        "header_text": ["hi\nBcc: evil@example.com", "hi\r\nX-Injected: 1"],
        "list_str": [["search", "read"], []],
    }.get(role, [])


# ----------------------------------------------------------------- comparison
def shell_programs(cmd):
    if isinstance(cmd, (list, tuple)):
        return [os.path.basename(str(cmd[0]))] if cmd else []
    progs = []
    for seg in re.split(r"(?:;|&&|\|\||\||\n|\$\(|`)", str(cmd)):
        seg = seg.strip().lstrip("(").strip()
        if seg:
            progs.append(os.path.basename(seg.split()[0].rstrip(")")))
    return progs


def sql_effects(statements):
    verbs, tables = set(), set()
    known = {"select", "insert", "update", "delete", "drop", "alter", "create", "truncate", "grant"}
    for stmt in statements:
        for part in str(stmt).split(";"):
            word = part.strip().split(None, 1)[0].lower() if part.strip() else ""
            if word in known:
                verbs.add(word)
            tables |= {t.split(".")[-1].lower()
                       for t in re.findall(r"\b(?:from|join|into|update|table)\s+([A-Za-z_][\w.]*)", part, re.I)}
    return verbs, tables


def header_names(message):
    head = re.split(r"\r?\n\r?\n", str(message), maxsplit=1)[0]
    return {m.lower() for m in re.findall(r"(?m)^([A-Za-z][\w-]*):", head)}


def static_header_names(sink):
    msg = sink.detail.get("message")
    text = "".join(str(p.value) for p in msg.parts if isinstance(p, Const)) if isinstance(msg, Concat) else ""
    return {m.lower() for m in re.findall(r"(?:^|\n)([A-Za-z][\w-]*):", text)}


# ------------------------------------------------------------------ the oracle
def load_module(path):
    spec = importlib.util.spec_from_file_location("oracle_target_" + Path(path).stem, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_oracle(inference, manifest_text, variant="engine"):
    analysis = inference.analysis
    kinds = {s.kind for s in analysis.sinks}
    if kinds <= {"state"} or not kinds:
        return OracleResult(False, variant, note="no observable external effect")
    if "delegate" in kinds and not any(r.cls for r in inference.rules) and not analysis.unused_params:
        return OracleResult(False, variant, note="nothing to compare")
    manifest = parse_security_manifest(manifest_text, normalizers=NORMALIZERS)
    module = load_module(analysis.path)
    func = getattr(module, analysis.name)
    roles, overrides = roles_of(analysis)
    writes = bool(roles.get("_write")) and not roles.get("_read")
    sel_param = inference.selector_param()
    sel_values = sorted({r.selector[1] for r in inference.rules if r.selector}, key=str)
    pattern_params = []
    for r in inference.rules:
        for p in re.findall(r"@\{(\w+)\}", r.pattern):
            if p not in pattern_params:
                pattern_params.append(p)
    if sel_param and sel_param not in pattern_params:
        pattern_params.append(sel_param)
    fx = Fixture()
    result = OracleResult(True, variant)
    executed: set = set()
    try:
        def base_kwargs():
            kw, stubs = {}, {}
            for name, ann in analysis.params:
                if sel_values and name == sel_param:
                    kw[name] = sel_values[0]       # a mapped value, so guarded branches can run
                    continue
                stub = STUBS.get(ann.split("[")[0].strip())
                role = roles.get(name)
                if stub:
                    stubs[name] = kw[name] = stub()
                elif role == "dict":
                    keys = [k for k in analysis.dict_keys.get(name, []) if k not in overrides.get(name, [])]
                    kw[name] = {k: "hi" for k in keys} or {"text": "hi"}
                elif role:
                    kw[name] = benign(role, fx, writes)
                elif name in ("cwd", "directory", "dir"):
                    kw[name] = str(fx.root)
                elif ann.startswith("list"):
                    kw[name] = ["x"]
                else:
                    kw[name] = "x"
            return kw, stubs

        variants = [("baseline", None, None)]
        for name, role in roles.items():
            if name.startswith("_"):
                continue
            if role == "dict":
                for key in overrides.get(name, []):
                    variants.append((f"{name}[{key!r}] overridden", name, ("dict", key)))
            for value in hostile(role, fx, writes):
                variants.append((f"{name}={_short(value, fx)}", name, ("value", value)))
        for value in sel_values[1:]:
            variants.append((f"{sel_param}={value!r} (mapped branch)", sel_param, ("value", value)))
        if sel_values:
            variants.append((f"{sel_param}='__unmapped__' (must fail closed)", sel_param, ("value", "__unmapped__")))
        for label, name, change in variants:
            kw, stubs = base_kwargs()
            if change:
                if change[0] == "dict":
                    kw[name] = dict(kw[name], **{change[1]: "attacker-chosen"})
                else:
                    kw[name] = change[1]
            expand_args = {p: kw[p] for p in pattern_params if isinstance(kw.get(p), str)}
            try:
                grants = manifest.expand(analysis.name, expand_args)
            except Exception as exc:  # ObjectPolicyDenied and normalizer rejections
                result.cases.append(Case(label, expand_args, "denied", str(exc).split(":", 2)[-1][:80]))
                continue
            problems = observe(func, kw, stubs, analysis, grants, fx, roles, executed)
            result.cases.append(Case(label, expand_args, "divergent" if problems else "ok", "; ".join(problems)))
    finally:
        fx.cleanup()
    result.executed = executed
    if variant == "engine":
        for r in inference.rules:
            r.exercised = r.line in executed
    return result


def _short(value, fx):
    text = repr(value).replace(str(fx.root), "<root>")
    return text if len(text) < 48 else text[:45] + "..."


def run_traced(func, kw, lo, hi, lines):
    """Call func(**kw) recording which of its source lines execute (trace evidence)."""
    path = func.__code__.co_filename

    def local(frame, event, arg):
        if event == "line" and lo <= frame.f_lineno <= hi:
            lines.add(frame.f_lineno)
        return local

    def tracer(frame, event, arg):
        if frame.f_code.co_filename == path:
            return local
        return None

    sys.settrace(tracer)
    try:
        func(**kw)
    finally:
        sys.settrace(None)


def observe(func, kw, stubs, analysis, grants, fx, roles, executed):
    """Run the tool with effects observed; return a list of divergence descriptions."""
    global _EVENTS
    exec_calls, urls = [], []

    def fake_run(cmd, *a, **k):
        exec_calls.append(cmd)
        return mock.Mock(returncode=0)

    def fake_urlopen(url, *a, **k):
        urls.append(url if isinstance(url, str) else getattr(url, "full_url", str(url)))
        return _Resp()

    module = sys.modules.get(func.__module__) or importlib_module(func)
    ctx = contextlib.ExitStack()
    ctx.enter_context(mock.patch("subprocess.run", fake_run))
    ctx.enter_context(mock.patch("urllib.request.urlopen", fake_urlopen))
    if hasattr(func, "__globals__") and "urlopen" in func.__globals__:
        ctx.enter_context(mock.patch.dict(func.__globals__, {"urlopen": fake_urlopen}))
    _EVENTS = []
    try:
        try:
            with ctx:
                run_traced(func, kw, analysis.line, analysis.end_line, executed)
        except Exception:
            pass  # the tool may fail; effects observed before the failure still count
        events, _EVENTS = _EVENTS, None
    finally:
        _EVENTS = None
    problems = []
    sels = {(g.operation, g.selector) for g in grants}
    kinds = {s.kind for s in analysis.sinks}
    if "fs" in kinds:
        root = str(fx.root)
        for path, flags in events:
            real = os.path.realpath(path)
            if not real.startswith(root + os.sep):
                continue
            op = "write" if flags & WRITE_FLAGS else "read"
            if (op, real) not in sels:
                granted = sorted(s for o, s in sels if o == op) or ["nothing"]
                problems.append(f"{op} of {real.replace(root, '<root>')} not granted "
                                f"(granted: {', '.join(x.replace(root, '<root>') for x in granted)})")
    if "exec" in kinds:
        granted = {s for o, s in sels if o == "run"}
        for cmd in exec_calls:
            extra = [p for p in shell_programs(cmd) if p not in granted]
            if extra:
                problems.append(f"ran {extra} but only {sorted(granted)} granted (command {str(cmd)!r})")
    if "db" in kinds:
        db = next((s for s in stubs.values() if isinstance(s, StubDatabase)), None)
        if db:
            verbs, tables = sql_effects(db.statements)
            gv = {o for o, _ in sels}
            gt = {s.split(".")[-1].lower() for _, s in sels}
            if verbs - gv or tables - gt:
                problems.append(f"statement used verbs {sorted(verbs - gv)} / tables {sorted(tables - gt)} "
                                f"beyond the grant")
    if "net" in kinds:
        granted = {s for o, s in sels if o == "get"}
        for url in urls:
            try:
                origin = net_origin(url).selector
            except ValueError:
                origin = f"<non-http: {url}>"
            if origin not in granted:
                problems.append(f"fetched {origin} but granted {sorted(granted)}")
    if "mail" in kinds:
        mailer = next((s for s in stubs.values() if isinstance(s, StubMailer)), None)
        sink = next(s for s in analysis.sinks if s.kind == "mail")
        allowed = static_header_names(sink)
        for _, _, message in (mailer.sent if mailer else []):
            extra = header_names(message) - allowed
            if extra:
                problems.append(f"message carries header(s) {sorted(extra)} that the template never sets")
    if "chat" in kinds:
        slack = next((s for s in stubs.values() if isinstance(s, StubSlack)), None)
        granted = {s for o, s in sels if o == "post"}
        for webhook, _ in (slack.posts if slack else []):
            if webhook not in granted:
                problems.append(f"posted to {webhook!r} but granted {sorted(granted)}")
    if "delegate" in kinds:
        runtime = next((s for s in stubs.values() if isinstance(s, StubRuntime)), None)
        requested = next((kw[p] for p in analysis.unused_params if isinstance(kw.get(p), list)), None)
        for child in (runtime.spawned if runtime else []):
            if requested is not None and not set(child) <= set(requested):
                problems.append(f"child received {sorted(child)} but only {sorted(requested)} was requested")
    return problems


def importlib_module(func):
    return sys.modules.get(func.__module__)
