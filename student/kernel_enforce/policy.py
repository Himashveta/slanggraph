"""Manifest -> kernel policy.  Four jobs:
  1. load_manifest      : parse declared grants
  2. mediate_*          : two argument-level checkers (the 'mediation' layer, stand-in for Cedar)
  3. lower_*            : compile grants into Landlock/seccomp rules (static, trace-exact, hybrid)
  4. diff_trace/residual: compare declared vs observed; measure authority the kernel leaves open
"""
import os, re, sys, shlex, shutil
from dataclasses import dataclass, field

# ------------------------------------------------------------------ manifest
OP_BITS = {("fs", "read"): ["READ_FILE", "READ_DIR"],
           ("fs", "create"): ["MAKE_REG", "WRITE_FILE", "TRUNCATE"],
           ("fs", "write"): ["WRITE_FILE", "TRUNCATE"],
           ("fs", "append"): ["WRITE_FILE"],
           ("exec", "run"): ["EXECUTE", "READ_FILE"]}   # kernel opens the binary for reading too
OP_EFFECTS = {"read": {"read", "listdir"}, "create": {"create", "write", "trunc", "read", "append"},
              "write": {"write", "trunc"}, "append": {"write", "append", "create"}}
BASELINE_EXEC = [("/bin/sh", ["EXECUTE", "READ_FILE"]), ("/usr/lib", ["READ_FILE", "READ_DIR", "EXECUTE"]),
                 ("/lib", ["READ_FILE", "READ_DIR", "EXECUTE"]), ("/lib64", ["READ_FILE", "READ_DIR", "EXECUTE"]),
                 ("/etc/ld.so.cache", ["READ_FILE"]), ("/dev/null", ["READ_FILE", "WRITE_FILE"])]


@dataclass
class Grant:
    cls: str; op: str; pattern: str; need: bool = True
    def args(self): return re.findall(r"@\{(\w+)\}", self.pattern)
    def regex(self, prefix_real=None):
        pat = self.pattern
        parts = re.split(r"@\{\w+\}", pat)
        return re.compile("[^/]+".join(re.escape(p) for p in parts))


def load_manifest(path, consts):
    """-> {tool: [Grant]}"""
    out, cur = {}, None
    for raw in open(path):
        line = raw.split("#")[0].rstrip()
        if not line.strip(): continue
        for k, v in consts.items(): line = line.replace("${%s}" % k, str(v))
        w = line.split()
        if w[0] == "tool": cur = out.setdefault(w[1], []); continue
        cls, op, pat, need = w[0], w[1], w[2], (w[3] == "need" if len(w) > 3 else True)
        cur.append(Grant(cls, op, pat, need))
    return out

# ------------------------------------------------------------------ mediation (argument-level)
def _lit_prefix(g): return g.pattern.split("@{")[0]

def mediate(grants, kwargs, mode):
    """mode 'naive'  : substitute args into the pattern text, realpath, string-prefix check (no separator)
       mode 'strict' : model what os.path.join does, realpath, fullmatch against the grant pattern.
       Returns (allowed, reason). Only checks resources named by args; anything else is invisible to it."""
    for g in grants:
        if g.cls == "fs" and g.args():
            a = g.args()[0]
            if a not in kwargs: continue
            v = str(kwargs[a]); lit = _lit_prefix(g)
            if mode == "naive":
                try: rp = os.path.realpath(g.pattern.replace("@{%s}" % a, v))
                except OSError as e: return False, f"naive: could not resolve {v}: {e}"
                if not rp.startswith(lit.rstrip("/")):
                    return False, f"naive: {rp} outside {lit}"
            else:
                try: rp = os.path.realpath(os.path.join(lit, v))
                except OSError as e: return False, f"strict: could not resolve {v}: {e}"
                rx = re.compile(re.escape(os.path.realpath(lit.rstrip("/"))) + "/[^/]+")
                if not rx.fullmatch(rp):
                    return False, f"strict: {rp} does not match {g.pattern}"
        if g.cls == "net" and "url" in kwargs:
            from urllib.parse import urlparse
            u = urlparse(kwargs["url"]); host, port = g.pattern.rsplit(":", 1)
            if (u.hostname, str(u.port)) != (host, port):
                return False, f"net: {u.hostname}:{u.port} not {g.pattern}"
    return True, ""

# ------------------------------------------------------------------ trace -> effects
RUNTIME_PREFIX = (sys.prefix, sys.base_prefix, "/usr/lib", "/usr/local/lib", "/lib", "/proc/", "/sys/",
                  "/dev/null", "/dev/urandom", "/etc/ld.so", "/usr/share/zoneinfo", "/etc/localtime")

def effects_from_trace(events, work):
    """audit events -> list of effects {kind, path/bin/port, ops}.  Child-process file access is NOT visible
    to audit hooks; for exec we add a heuristic read effect for absolute paths on the command line."""
    eff, runtime = [], 0
    for e in events:
        k = e[0]
        if k == "open":
            p, fl = os.path.abspath(e[1]), e[3] if isinstance(e[3], int) else 0
            if p.startswith(RUNTIME_PREFIX): runtime += 1; continue
            acc = fl & 3; ops = set()
            if acc in (0, 2): ops.add("read")
            if acc in (1, 2): ops.add("write")
            if fl & os.O_CREAT: ops.add("create")
            if fl & os.O_TRUNC: ops.add("trunc")
            if fl & os.O_APPEND: ops.add("append")
            eff.append(dict(kind="fs", path=p, ops=ops))
        elif k == "listdir":
            eff.append(dict(kind="fs", path=os.path.abspath(e[1]), ops={"listdir"}))
        elif k in ("unlink", "mkdir", "rename"):
            eff.append(dict(kind="fs", path=os.path.abspath(e[1]), ops={"create" if k == "mkdir" else "unlink"}))
        elif k == "exec":
            argv = e[2]; exe = e[1]
            if exe in ("/bin/sh", "/usr/bin/sh") and "-c" in argv:
                words = shlex.split(argv[argv.index("-c") + 1], posix=True)
                exe = shutil.which(words[0]) or words[0]; args = words[1:]
            else:
                exe = shutil.which(exe) or exe; args = argv[1:]
            eff.append(dict(kind="exec", path=os.path.realpath(exe) if exe.startswith("/") else exe, ops={"exec"}))
            for a in args:
                if a.startswith(work): eff.append(dict(kind="fs", path=os.path.abspath(a), ops={"read"}, heuristic=True))
        elif k == "connect" and len(e) == 3:
            eff.append(dict(kind="net", host=e[1], port=int(e[2]), ops={"connect"}))
    return eff, runtime

def _covers(g, ef):
    if g.cls != ef["kind"]: return False
    if ef["kind"] == "fs":
        if not g.regex().fullmatch(ef["path"]): return False
        return ef["ops"] <= OP_EFFECTS.get(g.op, set())
    if ef["kind"] == "exec": return g.pattern == ef["path"]
    if ef["kind"] == "net":
        h, p = g.pattern.rsplit(":", 1); return (h, p) == (ef["host"], str(ef["port"]))

def diff_trace(grants, effects):
    """Static(declared) vs dynamic(observed).  Returns (underdeclared effects, unexercised grants)."""
    under = [e for e in effects if not any(_covers(g, e) for g in grants)]
    unex = [g for g in grants if not any(_covers(g, e) for e in effects)]
    return under, unex

# ------------------------------------------------------------------ lowering
@dataclass
class Policy:
    name: str
    fs: list = field(default_factory=list)          # [path, [bits], origin]   origin = grant pattern | 'baseline'
    net_connect: list = field(default_factory=list)
    seccomp: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)
    def to_runner(self):
        return dict(fs=[[p, b] for p, b, _ in self.fs], net_connect=self.net_connect, seccomp=self.seccomp)

def _fs_rule(g, bits):
    """Where Landlock can attach this grant. Landlock needs an existing inode: file if it exists, else the parent dir."""
    lit = _lit_prefix(g)
    if g.args():                                     # pattern with a hole -> the directory above the hole
        d = os.path.dirname(lit.rstrip("/") + "/x") if lit.endswith("/") else os.path.dirname(lit)
        return d, bits, "dir (pattern hole -> directory grant)"
    if os.path.exists(g.pattern) and g.op != "create":
        return g.pattern, bits, "exact file"
    return os.path.dirname(g.pattern), bits, "parent dir (target may not exist yet)"

def lower_static(tool, grants):
    p = Policy("kernel_static")
    exec_used = net_used = False
    for g in grants:
        if g.cls == "fs":
            path, bits, how = _fs_rule(g, OP_BITS[("fs", g.op)]); p.fs.append([path, bits, g.pattern]); p.notes.append((g.pattern, how))
        elif g.cls == "exec":
            p.fs.append([g.pattern, ["EXECUTE", "READ_FILE"], g.pattern]); exec_used = True
        elif g.cls == "net":
            p.net_connect.append(int(g.pattern.rsplit(":", 1)[1])); net_used = True
            p.notes.append((g.pattern, "port only; host not expressible in Landlock"))
    if exec_used: p.fs += [[a, b, "baseline"] for a, b in BASELINE_EXEC]
    p.seccomp = dict(deny_exec=not exec_used, deny_inet_sockets=not net_used, deny_ptrace=True)
    return p

OBS_BITS = {"read": ["READ_FILE"], "listdir": ["READ_DIR"], "write": ["WRITE_FILE"], "append": ["WRITE_FILE"],
            "create": ["MAKE_REG"], "trunc": ["TRUNCATE"], "exec": ["EXECUTE", "READ_FILE"]}

def lower_hybrid(tool, grants, effects):
    """Static rule, but rights narrowed to what a benign trace actually used (unexercised grants stay static)."""
    p = lower_static(tool, grants); p.name = "kernel_hybrid"
    for rule in p.fs:
        g = next((g for g in grants if g.pattern == rule[2]), None)
        if g is None or g.cls != "fs": continue
        mine = [e for e in effects if _covers(g, e)]
        if not mine: continue                         # unexercised: keep static (uncertain)
        seen = set(b for e in mine for o in e["ops"] for b in OBS_BITS.get(o, []))
        rule[1] = [b for b in rule[1] if b in seen]
    return p

def lower_trace_exact(tool, effects):
    p = Policy("kernel_trace"); exec_used = net_used = False
    for e in effects:
        if e["kind"] == "fs":
            bits = sorted(set(b for o in e["ops"] for b in OBS_BITS.get(o, [])))
            path = e["path"]
            if "create" in e["ops"] or not os.path.exists(path): path = os.path.dirname(path)
            for r in p.fs:
                if r[0] == path: r[1] = sorted(set(r[1]) | set(bits)); break
            else: p.fs.append([path, bits, "observed"])
        elif e["kind"] == "exec": p.fs.append([e["path"], ["EXECUTE", "READ_FILE"], "observed"]); exec_used = True
        elif e["kind"] == "net": p.net_connect.append(e["port"]); net_used = True
    if exec_used: p.fs += [[a, b, "baseline"] for a, b in BASELINE_EXEC]
    p.seccomp = dict(deny_exec=not exec_used, deny_inet_sockets=not net_used, deny_ptrace=True)
    return p

# ------------------------------------------------------------------ residual authority
def _files_under(path):
    if os.path.isfile(path): return [path]
    out = []
    for r, _, fs in os.walk(path): out += [os.path.join(r, f) for f in fs]
    return out

def residual(policy, grants):
    """What the kernel rule allows that the manifest never granted (non-baseline rules only)."""
    res = dict(extra_files=[], any_name_create=False, rights=0, host_unrestricted=bool(policy.net_connect),
               denied_classes=[k for k, v in (("exec", policy.seccomp.get("deny_exec")),
                                              ("inet-socket", policy.seccomp.get("deny_inet_sockets"))) if v])
    rx = [g.regex() for g in grants if g.cls == "fs"]
    for path, bits, origin in policy.fs:
        if origin == "baseline": continue
        res["rights"] += len(bits)
        if "EXECUTE" in bits and os.path.isfile(path): continue
        for f in _files_under(path):
            if not any(r.fullmatch(f) for r in rx): res["extra_files"].append(f)
        if "MAKE_REG" in bits and os.path.isdir(path):
            probe = os.path.join(path, "zz_never_named")
            if not any(r.fullmatch(probe) for r in rx): res["any_name_create"] = True
    res["extra_files"] = sorted(set(res["extra_files"]))
    return res
