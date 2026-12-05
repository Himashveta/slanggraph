"""Static analysis: find the side effects (sinks) of a tool and how each
resource is built from the tool's parameters.

Deliberately small: a single forward pass over each function body, tracking an
environment that maps local names to symbolic values (see model.py). Adding a new
API is a table entry in INTERFACES / FS_METHODS, not new logic.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field

from .model import (Attr, Concat, Const, DictGet, Join, Opaque, Param, Sink,
                    ToolAnalysis, params_in)

# Injected dependencies are recognised by their annotation.
# annotation -> method -> (kind, op, resource argument: index or keyword name)
INTERFACES = {
    "Database": {"execute": ("db", None, 0)},
    "Mailer": {"sendmail": ("mail", "send", 1)},
    "SlackClient": {"post_to_slack": ("chat", "post", 0)},
    "AgentRuntime": {"spawn_child": ("delegate", "spawn", "tools")},
}
FS_METHODS = {"read_text": "read", "read_bytes": "read",
              "write_text": "write", "write_bytes": "write"}
SUBPROCESS_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}
MUTATORS = {"append", "add", "extend", "put", "update", "insert"}
SWALLOWED = {"OSError", "IOError", "Exception", "BaseException", "PermissionError",
             "FileNotFoundError"}
# os/shutil calls that touch files: name -> list of (argument index, op)
OS_FS = {"remove": [(0, "write")], "unlink": [(0, "write")], "rmdir": [(0, "write")],
         "rename": [(0, "write"), (1, "write")], "replace": [(0, "write"), (1, "write")],
         "truncate": [(0, "write")], "chmod": [(0, "write")], "chown": [(0, "write")],
         "utime": [(0, "write")], "mkdir": [(0, "write")], "makedirs": [(0, "write")],
         "listdir": [(0, "read")], "scandir": [(0, "read")]}
SHUTIL_FS = {"copy": [(0, "read"), (1, "write")], "copy2": [(0, "read"), (1, "write")],
             "copyfile": [(0, "read"), (1, "write")], "move": [(0, "write"), (1, "write")],
             "rmtree": [(0, "write")]}
METADATA = {"chmod", "chown", "utime"}
# module roots whose calls can have side effects; a call under one of these that no rule above
# recognises must not silently disappear from the manifest
IO_ROOTS = {"socket", "http", "requests", "httpx", "aiohttp", "urllib", "smtplib", "sqlite3", "ftplib",
            "telnetlib", "paramiko", "shutil", "os", "subprocess", "asyncio"}
PURE = ("os.path.", "os.environ", "os.getenv", "os.getcwd", "os.fspath", "os.sep", "urllib.parse.",
        "shutil.which", "os.getpid", "os.cpu_count", "os.urandom",
        # descriptor operations act on a resource already named by the os.open/socket sink that made the fd
        "os.read", "os.write", "os.close", "os.fstat", "os.lseek", "os.fsync", "os.pread", "os.pwrite")


@dataclass
class Ctx:
    optional: bool = False
    guards: tuple = ()

    def with_optional(self, value: bool) -> "Ctx":
        return Ctx(self.optional or value, self.guards)

    def with_guards(self, extra: tuple) -> "Ctx":
        return Ctx(self.optional, self.guards + extra)


def _env_read(node):
    """'${VAR}' if node reads an environment variable (os.environ[...], .get, os.getenv), else None."""
    while isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("int", "str", "float") \
            and len(node.args) == 1:
        node = node.args[0]
    if isinstance(node, ast.Subscript) and ast.unparse(node.value) == "os.environ" \
            and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
        return "${%s}" % node.slice.value
    if isinstance(node, ast.Call) and ast.unparse(node.func) in ("os.environ.get", "os.getenv") and node.args \
            and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
        return "${%s}" % node.args[0].value
    return None


def module_aliases(tree):
    out = {}
    for n in tree.body:
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.asname: out[a.asname] = a.name
        elif isinstance(n, ast.ImportFrom) and n.module:
            for a in n.names:
                out[a.asname or a.name] = f"{n.module}.{a.name}"
    return out


def module_context(tree):
    """Config helpers (zero-argument functions that return an environment variable) and the
    module's functions, so calls one level deep can be followed."""
    helpers, funcs = {}, {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            funcs[node.name] = node
            body = [b for b in node.body if not (isinstance(b, ast.Expr) and isinstance(b.value, ast.Constant))]
            if not node.args.args and len(body) == 1 and isinstance(body[0], ast.Return) and body[0].value is not None:
                var = _env_read(body[0].value)
                if var:
                    helpers[node.name] = var
    helpers["__aliases__"] = module_aliases(tree)
    return helpers, funcs


class FunctionAnalyzer:
    def __init__(self, func: ast.FunctionDef, path: str, module=None, depth: int = 0, via: str = ""):
        self.func = func
        self.path = path
        self.helpers, self.funcs = module or ({}, {})
        self.helpers = dict(self.helpers); self.mod_aliases = self.helpers.pop("__aliases__", {})
        self.depth, self.via = depth, via
        self.sinks: list = []
        self.aliases = dict(self.mod_aliases)
        for n in ast.walk(func):
            if isinstance(n, ast.Import):
                for a in n.names:
                    if a.asname: self.aliases[a.asname] = a.name
            elif isinstance(n, ast.ImportFrom) and n.module:
                for a in n.names:
                    self.aliases[a.asname or a.name] = f"{n.module}.{a.name}"
        self.annot = {}
        self.params = []
        for a in func.args.args + func.args.kwonlyargs:
            text = ast.unparse(a.annotation) if a.annotation else ""
            self.params.append((a.arg, text))
            self.annot[a.arg] = text

    # ------------------------------------------------------------ symbolic eval
    def eval(self, node, env):
        if isinstance(node, ast.Constant):
            return Const(node.value)
        if isinstance(node, ast.Name):
            return env.get(node.id, Opaque(node.id))
        if isinstance(node, ast.JoinedStr):
            parts = []
            for v in node.values:
                s = self.eval(v.value, env) if isinstance(v, ast.FormattedValue) else self.eval(v, env)
                parts.extend(s.parts if isinstance(s, Concat) else [s])
            return parts[0] if len(parts) == 1 else Concat(tuple(parts))
        if isinstance(node, ast.BinOp):
            left, right = self.eval(node.left, env), self.eval(node.right, env)
            if isinstance(node.op, ast.Div):
                return Join(left, right, "pathlib")
            if isinstance(node.op, ast.Add):
                return Concat((left, right))
        if isinstance(node, ast.Attribute):
            inner = self.eval(node.value, env)
            return Attr(inner, node.attr) if params_in(inner) else Opaque(ast.unparse(node))
        var = _env_read(node)
        if var:
            return Const(var)
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) \
                and isinstance(node.slice.value, str):
            inner = self.eval(node.value, env)
            if params_in(inner):
                return DictGet(inner, node.slice.value, None)
        if isinstance(node, ast.Call):
            return self.eval_call(node, env)
        return Opaque(ast.unparse(node))

    def eval_call(self, node, env):
        f = node.func
        name = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else "")
        dotted = ast.unparse(f)
        var = _env_read(node)
        if var:
            return Const(var)
        if isinstance(f, ast.Name) and f.id in self.helpers and not node.args:
            return Const(self.helpers[f.id])                    # config helper -> manifest constant
        if name in ("int", "float") and len(node.args) == 1:
            return self.eval(node.args[0], env)
        if name in ("urlparse", "urlsplit") and node.args:     # u.hostname / u.port stay tied to the URL
            return self.eval(node.args[0], env)
        if name in ("Path", "PurePath", "PurePosixPath", "PosixPath") and node.args:
            syms = [self.eval(a, env) for a in node.args]
            acc = syms[0]
            for nxt in syms[1:]:
                acc = Join(acc, nxt, "pathlib")
            return acc
        if dotted == "os.path.join" and node.args:
            syms = [self.eval(a, env) for a in node.args]
            acc = syms[0]
            for nxt in syms[1:]:
                acc = Join(acc, nxt, "os.path.join")
            return acc
        if name in ("str", "fspath") and len(node.args) == 1:
            return self.eval(node.args[0], env)
        if isinstance(f, ast.Attribute) and f.attr == "get" and node.args \
                and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            inner = self.eval(f.value, env)
            if params_in(inner):
                default = self.eval(node.args[1], env) if len(node.args) > 1 else None
                return DictGet(inner, node.args[0].value, default)
        return Opaque(ast.unparse(node))

    def resolve(self, dotted):
        head, _, rest = dotted.partition(".")
        full = self.aliases.get(head, head)
        return f"{full}.{rest}" if rest else full

    # ----------------------------------------------------------------- sinks
    def add(self, kind, op, resource, node, api, ctx, **detail):
        self.sinks.append(Sink(kind, op, resource, node.lineno, self.via + api,
                               ctx.optional, ctx.guards, detail))

    def match(self, call, env, ctx):
        f = call.func
        # builtin open(path, mode)
        if isinstance(f, ast.Name) and f.id == "open" and call.args:
            mode = self._const_arg(call, 1, "mode", "r")
            self._add_modes(call, self.eval(call.args[0], env), mode, "open", ctx)
            return
        if isinstance(f, ast.Name) and f.id == "urlopen" and call.args:
            self.add("net", "get", self.eval(call.args[0], env), call, "urlopen", ctx)
            return
        if isinstance(f, ast.Attribute):
            recv_text = self.resolve(ast.unparse(f.value))
            if recv_text == "os" and f.attr == "open" and call.args:
                flags = {n.attr if isinstance(n, ast.Attribute) else n.id
                         for n in ast.walk(call.args[1]) if isinstance(n, (ast.Attribute, ast.Name))} \
                    if len(call.args) > 1 else set()
                writes = bool(flags & {"O_WRONLY", "O_RDWR", "O_APPEND", "O_CREAT", "O_TRUNC"})
                reads = "O_WRONLY" not in flags
                res = self.eval(call.args[0], env)
                if reads:
                    self.add("fs", "read", res, call, "os.open", ctx)
                if writes:
                    self.add("fs", "write", res, call, "os.open", ctx)
                return
            if recv_text.endswith("urllib.request") and f.attr == "urlopen" and call.args:
                self.add("net", "get", self.eval(call.args[0], env), call, "urlopen", ctx)
                return
            if recv_text == "subprocess" and f.attr in SUBPROCESS_FUNCS and call.args:
                self._subprocess(call, env, ctx)
                return
            if f.attr in FS_METHODS:
                self.add("fs", FS_METHODS[f.attr], self.eval(f.value, env), call,
                         f"Path.{f.attr}", ctx)
                return
            if f.attr == "open" and (isinstance(f.value, ast.Call) or
                                     isinstance(self.eval(f.value, env), Join)):
                mode = self._const_arg(call, 0, "mode", "r")
                self._add_modes(call, self.eval(f.value, env), mode, "Path.open", ctx)
                return
            # injected dependency, recognised by the parameter's annotation
            if isinstance(f.value, ast.Name) and f.value.id in self.annot:
                table = INTERFACES.get(self.annot[f.value.id].split("[")[0].strip(), {})
                if f.attr in table:
                    self._interface(call, env, ctx, *table[f.attr])
                    return
            # mutation of module-level state (e.g. OUTBOX.append(...))
            if f.attr in MUTATORS and isinstance(f.value, ast.Name) and f.value.id not in env:
                self.add("state", "mutate", Opaque(f.value.id), call, f"{f.value.id}.{f.attr}", ctx)
                return
            dotted = self.resolve(ast.unparse(f))
            if dotted.endswith(("HTTPConnection", "HTTPSConnection")) and call.args:
                host = self.eval(call.args[0], env)
                if isinstance(host, Attr) and host.name in ("hostname", "netloc"):
                    self.add("net", "connect", host.source, call, dotted, ctx, from_url=True)
                else:
                    port = self.eval(call.args[1], env) if len(call.args) > 1 else Const("80")
                    self.add("net", "connect", Concat((host, Const(":"), port)), call, dotted, ctx)
                return
            if dotted in ("socket.create_connection",) and call.args:
                a = call.args[0]
                res = (Concat((self.eval(a.elts[0], env), Const(":"), self.eval(a.elts[1], env)))
                       if isinstance(a, ast.Tuple) and len(a.elts) == 2 else self.eval(a, env))
                self.add("net", "connect", res, call, dotted, ctx)
                return
            if recv_text == "os" and f.attr in ("system", "popen") and call.args:
                self.add("exec", "run", self.eval(call.args[0], env), call, dotted, ctx, shell=True)
                return
            table = OS_FS if recv_text == "os" else SHUTIL_FS if recv_text == "shutil" else {}
            if f.attr in table:
                for idx, op in table[f.attr]:
                    if len(call.args) > idx:
                        self.add("fs", op, self.eval(call.args[idx], env), call, dotted, ctx,
                                 metadata=f.attr in METADATA)
                return
            root = dotted.split(".")[0]
            if root in IO_ROOTS and not dotted.startswith(PURE) and "(" not in dotted:
                self.add("io", "unknown", Opaque(dotted), call, dotted, ctx)
                return
        # a call to another function of the same module: follow it one level, binding its parameters
        if isinstance(f, ast.Name) and f.id in self.funcs and f.id not in self.helpers \
                and f.id != self.func.name and self.depth < 2:
            callee = self.funcs[f.id]
            names = [a.arg for a in callee.args.args]
            bound = {n: self.eval(v, env) for n, v in zip(names, call.args)}
            bound.update({k.arg: self.eval(k.value, env) for k in call.keywords if k.arg in names})
            sub = FunctionAnalyzer(callee, self.path, (self.helpers, self.funcs), self.depth + 1,
                                   f"{self.via}{f.id}() -> ")
            sub_env = {n: bound.get(n, Opaque(n)) for n in names}
            sub.visit(callee.body, sub_env, ctx)
            self.sinks.extend(sub.sinks)

    def _const_arg(self, call, index, kw, default):
        if len(call.args) > index and isinstance(call.args[index], ast.Constant):
            return call.args[index].value
        for k in call.keywords:
            if k.arg == kw and isinstance(k.value, ast.Constant):
                return k.value.value
        return default

    def _add_modes(self, call, res, mode, api, ctx):
        mode = str(mode)
        if "r" in mode or "+" in mode:
            self.add("fs", "read", res, call, api, ctx)
        if any(c in mode for c in "wax+"):
            self.add("fs", "write", res, call, api, ctx)

    def _subprocess(self, call, env, ctx):
        shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                    for k in call.keywords)
        first = call.args[0]
        if isinstance(first, (ast.List, ast.Tuple)) and first.elts:
            self.add("exec", "run", self.eval(first.elts[0], env), call, "subprocess", ctx, shell=False)
        else:
            self.add("exec", "run", self.eval(first, env), call, "subprocess", ctx, shell=shell)

    def _interface(self, call, env, ctx, kind, op, where):
        arg = None
        if isinstance(where, int) and len(call.args) > where:
            arg = call.args[where]
        for k in call.keywords:
            if k.arg == where:
                arg = k.value
        if arg is None and isinstance(where, str) and len(call.args) > 1:
            arg = call.args[1]
        res = self.eval(arg, env) if arg is not None else Opaque("?")
        detail = {}
        if kind == "mail" and len(call.args) > 2:
            detail["message"] = self.eval(call.args[2], env)
        self.add(kind, op or "select", res, call, f"{kind}.interface", ctx, **detail)

    # ---------------------------------------------------------------- walking
    def scan(self, expr, env, ctx):
        if expr is None:
            return
        for node in ast.walk(expr):
            if isinstance(node, ast.Call):
                self.match(node, env, ctx)

    def swallows(self, handler) -> bool:
        if any(isinstance(n, ast.Raise) for n in ast.walk(handler)):
            return False
        t = handler.type
        if t is None:
            return True
        names = [ast.unparse(e) for e in (t.elts if isinstance(t, ast.Tuple) else [t])]
        return any(n.split(".")[-1] in SWALLOWED for n in names)

    def guards_of(self, test, env):
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.left, ast.Name) \
                and test.left.id in self.annot:
            comp = test.comparators[0]
            if isinstance(test.ops[0], ast.Eq) and isinstance(comp, ast.Constant):
                return ((test.left.id, comp.value),)
        return ()

    def visit(self, stmts, env, ctx):
        for st in stmts:
            if isinstance(st, ast.If):
                self.scan(st.test, env, ctx)
                self.visit(st.body, dict(env), ctx.with_guards(self.guards_of(st.test, env)))
                self.visit(st.orelse, dict(env), ctx)
            elif isinstance(st, ast.Try):
                opt = any(self.swallows(h) for h in st.handlers)
                self.visit(st.body, env, ctx.with_optional(opt))
                for h in st.handlers:
                    self.visit(h.body, env, ctx)
                self.visit(st.orelse, env, ctx)
                self.visit(st.finalbody, env, ctx)
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                for item in st.items:
                    self.scan(item.context_expr, env, ctx)
                    if isinstance(item.optional_vars, ast.Name):
                        env[item.optional_vars.id] = self.eval(item.context_expr, env)
                self.visit(st.body, env, ctx)
            elif isinstance(st, ast.For) and isinstance(st.iter, (ast.Tuple, ast.List)) and 0 < len(st.iter.elts) <= 8 \
                    and all(isinstance(e, (ast.Tuple, ast.Constant)) for e in st.iter.elts):
                for elt in st.iter.elts:                  # literal iteration space: bind each element
                    e2 = dict(env)
                    if isinstance(st.target, ast.Tuple) and isinstance(elt, ast.Tuple) and len(elt.elts) == len(st.target.elts):
                        for t, v in zip(st.target.elts, elt.elts):
                            if isinstance(t, ast.Name): e2[t.id] = self.eval(v, env)
                    elif isinstance(st.target, ast.Name):
                        e2[st.target.id] = self.eval(elt, env)
                    self.visit(st.body, e2, ctx)
                self.visit(st.orelse, dict(env), ctx)
            elif isinstance(st, (ast.For, ast.While)):
                self.scan(getattr(st, "iter", None) or getattr(st, "test", None), env, ctx)
                self.visit(st.body, dict(env), ctx)
                self.visit(st.orelse, dict(env), ctx)
            elif isinstance(st, ast.Assign):
                self.scan(st.value, env, ctx)
                value = self.eval(st.value, env)
                for t in st.targets:
                    if isinstance(t, ast.Name):
                        env[t.id] = value
            elif isinstance(st, ast.AnnAssign) and st.value is not None:
                self.scan(st.value, env, ctx)
                if isinstance(st.target, ast.Name):
                    env[st.target.id] = self.eval(st.value, env)
            elif isinstance(st, (ast.Return, ast.Expr, ast.AugAssign)):
                self.scan(getattr(st, "value", None), env, ctx)

    def run(self) -> ToolAnalysis:
        env = {name: Param(name) for name, _ in self.params}
        self.visit(self.func.body, env, Ctx())
        loaded = {n.id for n in ast.walk(self.func) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
        unused = [p for p, _ in self.params if p not in loaded]
        keys: dict = {}
        for n in ast.walk(self.func):
            if isinstance(n, ast.Subscript) and isinstance(n.value, ast.Name) and n.value.id in self.annot \
                    and isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str):
                keys.setdefault(n.value.id, []).append(n.slice.value)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get" \
                    and isinstance(n.func.value, ast.Name) and n.func.value.id in self.annot \
                    and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
                keys.setdefault(n.func.value.id, []).append(n.args[0].value)
        return ToolAnalysis(self.func.name, self.path, self.func.lineno, self.params,
                            ast.get_docstring(self.func) or "", self.sinks, unused, keys,
                            getattr(self.func, "end_lineno", self.func.lineno),
                            declared_from_decorators(self.func))


def analyze_file(path: str, names=None) -> dict:
    """Analyze the named top-level functions of a Python file (all if names is None)."""
    tree = ast.parse(open(path, encoding="utf-8").read(), filename=path)
    module = module_context(tree)
    out = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and (not names or node.name in names):
            out[node.name] = FunctionAnalyzer(node, path, module).run()
    return out


def declared_from_decorators(func):
    """Read `@effects(Effect.READ, resources=[ResourceArg("path", "path", "realpath")])`."""
    for dec in func.decorator_list:
        if isinstance(dec, ast.Call) and ast.unparse(dec.func).split(".")[-1] == "effects":
            effects = [ast.unparse(a).split(".")[-1] for a in dec.args]
            resources = []
            for kw in dec.keywords:
                if kw.arg == "resources" and isinstance(kw.value, (ast.List, ast.Tuple)):
                    for elt in kw.value.elts:
                        if isinstance(elt, ast.Call) and elt.args and isinstance(elt.args[0], ast.Constant):
                            resources.append(elt.args[0].value)
            return {"effects": effects, "resources": resources, "source": f"@effects at line {dec.lineno}"}
    return None
