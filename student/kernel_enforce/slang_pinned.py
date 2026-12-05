"""Identity-bound kernel enforcement for slangGraph's Cedar object-grant path.

Plugs into slangGraph's existing extension points only (no core changes):
  * normalizer  `fs.pinned_realpath` : canonical path + trusted attributes {dev, ino}
                                        (they enter Cedar's entity and the grant digest)
  * enforcer    KernelPinnedEnforcer  : registered for EnforcementKind.KERNEL
  * dispatcher  PinnedLandlockDispatcher : opens each grant line's object, checks dev/ino against
                the GRANT (i.e. the decision), builds a Landlock rule from that descriptor,
                runs the tool in a forked child, returns an honest receipt.
For comparison: NameLandlockDispatcher lowers by re-resolving the selector with slangGraph's own
build_ruleset (what LandlockSandboxExecutor does today)."""
import os, sys, json, time, ctypes, hashlib, inspect, pickle
from langgraph.prebuilt.security import object_policy as OP
from langgraph.prebuilt.security import landlock as SL
from langgraph.prebuilt.security.enforcement import ActivationReceipt, EnforcementMode, RuleEnforcement, SupportLevel
from langgraph.prebuilt.security.execution import HostExecutionDenied, HostExecutionResult

HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import landlock as KE                                          # this project's ctypes Landlock wrapper

KERNEL_CLASS = "kfs"

def fs_pinned_realpath(value):
    """Like slangGraph's fs.realpath, but also records the object's identity as trusted attributes."""
    from pathlib import Path
    try:
        resolved = Path(value).resolve(strict=True)
        st = os.stat(resolved)
    except (OSError, RuntimeError) as exc:
        raise ValueError("path does not exist or cannot be resolved") from exc
    return OP.NormalizedObject(os.fspath(resolved), {"dev": str(st.st_dev), "ino": str(st.st_ino)})

def kernel_class():
    return OP.ObjectClass(name=KERNEL_CLASS, operations=frozenset({"read"}), object_kind="path",
                          normalizer="fs.pinned_realpath", attributes=frozenset({"dev", "ino"}),
                          enforced_by=OP.EnforcementKind.KERNEL, lowering="landlock_pinned")

class KernelPinnedEnforcer:
    enforcer_id = "landlock-pinned-inode"
    def supports(self, object_class, line):
        return line.class_name == KERNEL_CLASS and line.operation == "read" and {"dev", "ino"} <= set(line.attributes)

def python_roots():
    import langchain_core
    roots = {sys.prefix, sys.base_prefix, os.path.dirname(os.path.dirname(langchain_core.__file__)),
             os.path.dirname(os.path.dirname(OP.__file__))}
    return sorted(r for r in roots if os.path.isdir(r))

def _receipt(principal, call, grant, mechanism, support):
    context = hashlib.sha256(json.dumps({"call": call.call_id, "principal": principal.user_id, "tool": call.tool.name}, sort_keys=True).encode()).hexdigest()
    plan = hashlib.sha256(json.dumps({"grant": grant.digest, "mechanism": mechanism}, sort_keys=True).encode()).hexdigest()
    return ActivationReceipt(grant_digest=grant.digest, plan_digest=plan, host_digest=mechanism, context_digest=context,
                             nonce=call.call_id, mode=EnforcementMode.ENFORCED, evidence=(),
                             activated_obligations=frozenset(l.line_id for l in grant.lines), valid_until=time.time() + 60,
                             rule_enforcement=tuple(RuleEnforcement(l.line_id, support, mechanism) for l in grant.lines))

def _run_in_child(tool, args, apply_fn, between=None):
    """Fork; child applies the kernel policy to itself, then runs the tool. Returns ('ok', value) or ('err', text).
    between: optional callback the PARENT runs after the child is confined and before the tool body starts
    (experiment hook for the lowering->use window)."""
    r, w = os.pipe()
    if between: sr, sw = os.pipe(); gr, gw = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        if between: os.close(sr); os.close(gw)
        res = None
        try: apply_fn()
        except BaseException as e: res = ("err", f"{type(e).__name__}: {e}")
        if between:
            os.write(sw, b"R"); os.read(gr, 1)                       # confined; wait for the parent's go
        if res is None:
            try: res = ("ok", str(tool.invoke(dict(args))))
            except BaseException as e: res = ("err", f"{type(e).__name__}: {e}")
        os.write(w, pickle.dumps(res)); os._exit(0)
    os.close(w)
    if between:
        os.close(sw); os.close(gr)
        if os.read(sr, 1) == b"R": between()
        try: os.write(gw, b"G")
        except OSError: pass
        os.close(sr); os.close(gw)
    data = b""
    while True:
        chunk = os.read(r, 65536)
        if not chunk: break
        data += chunk
    os.waitpid(pid, 0); os.close(r)
    return pickle.loads(data) if data else ("err", "child produced no result")

def _tool_args(call):
    return {n: call.normalized.get(n, v) for n, v in call.args.items()}

class PinnedLandlockDispatcher:
    """Decision-bound: the kernel rule names the inode Cedar decided on, or the call is refused."""
    mechanism = "landlock:pinned-inode"
    def __init__(self, tool, before_lowering=None, divergence_log=None, trace=None, after_lowering=None):
        self.tool, self.before_lowering, self.after_lowering = tool, before_lowering, after_lowering
        self.divergence_log = divergence_log if divergence_log is not None else []
        self._t = trace or (lambda msg: None)                     # optional step-by-step printer
    def invoke(self, principal, call, grant):
        t = self._t
        t(f"[D1] dispatcher received grant {grant.digest[:12]} with {len(grant.lines)} line(s) for call {call.call_id}")
        if self.before_lowering:
            t("[D2] (experiment) attacker hook runs now: AFTER Cedar decided, BEFORE lowering"); self.before_lowering()
        pinned = []
        for line in grant.lines:
            if line.class_name != KERNEL_CLASS: raise HostExecutionDenied(f"pinned:unsupported_line:{line.line_id}")
            fd = os.open(line.selector, os.O_PATH | os.O_CLOEXEC)
            st = os.fstat(fd)
            t(f"[D3] line {line.line_id}: opened {line.selector} as fd {fd}; now dev={st.st_dev} ino={st.st_ino}")
            t(f"[D4] grant (= Cedar's decision) says dev={line.attributes['dev']} ino={line.attributes['ino']}")
            if (str(st.st_dev), str(st.st_ino)) != (line.attributes["dev"], line.attributes["ino"]):
                os.close(fd)
                t("[D5] MISMATCH: the object at this name is not the one Cedar approved -> refuse, nothing runs")
                raise HostExecutionDenied(f"pinned:identity_changed:{line.line_id}:{line.selector}")
            t("[D5] identity matches: this descriptor IS the approved object")
            pinned.append(fd)
        roots = python_roots()
        t(f"[D6] Landlock rules: READ_FILE on fd(s) {pinned} + read-only runtime roots {roots}")
        def apply():
            KE.apply_landlock([(f"fd:{fd}", ["READ_FILE"]) for fd in pinned] + [(p, ["READ_FILE", "READ_DIR"]) for p in roots])
        t("[D7] fork child -> child applies Landlock to itself (irreversible) -> child runs the tool body")
        kind, value = _run_in_child(self.tool, _tool_args(call), apply, self.after_lowering)
        for fd in pinned: os.close(fd)
        if kind == "err":
            t(f"[D8] child failed: {value[:100]}")
            if "Permission denied" in value: self.divergence_log.append(dict(call=call.call_id, approved=[l.selector for l in grant.lines], error=value))
            raise HostExecutionDenied(f"pinned:tool_failed:{value[:160]}")
        t(f"[D8] child returned {value[:40]!r}; build receipt: every line EXACT via {self.mechanism}, digest {grant.digest[:12]}")
        return HostExecutionResult(value, _receipt(principal, call, grant, self.mechanism, SupportLevel.EXACT))
    async def ainvoke(self, principal, call, grant): return self.invoke(principal, call, grant)
    def confirm_termination(self, recovery): return True

class NameLandlockDispatcher(PinnedLandlockDispatcher):
    """Baseline: lower by re-resolving the selector string with slangGraph's own build_ruleset."""
    mechanism = "landlock:by-name(slangGraph build_ruleset)"
    def invoke(self, principal, call, grant):
        if self.before_lowering: self.before_lowering()
        GR, AD = SL.GrantRule, SL.AuthorityDomain
        rules = [GR(rule_id=l.line_id, domain=AD.FILESYSTEM, operation="read", selector=l.selector) for l in grant.lines]
        rules += [GR(rule_id=f"runtime{i}", domain=AD.FILESYSTEM, operation="read", selector=p) for i, p in enumerate(python_roots())]
        try:
            rs = SL.build_ruleset(rules, abi=SL.probe_landlock_abi())
        except (OSError, ValueError) as e:
            raise HostExecutionDenied(f"name:lowering_refused:{e}")
        fd = getattr(rs, "fd", None) or getattr(rs, "ruleset_fd", None) or rs[0]
        def apply():
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.prctl(38, 1, 0, 0, 0) or libc.syscall(446, fd, 0): raise OSError(ctypes.get_errno(), "restrict_self")
        kind, value = _run_in_child(self.tool, _tool_args(call), apply, self.after_lowering)
        os.close(fd)
        if kind == "err": raise HostExecutionDenied(f"name:tool_failed:{value[:160]}")
        return HostExecutionResult(value, _receipt(principal, call, grant, self.mechanism, SupportLevel.EXACT))

class HookedTrustedDispatcher:
    """slangGraph's default _TrustedInProcessDispatcher with the same attacker hook, for comparison."""
    def __init__(self, tool, before_lowering=None):
        self.inner, self.before_lowering = OP._TrustedInProcessDispatcher(tool), before_lowering
    def invoke(self, principal, call, grant):
        if self.before_lowering: self.before_lowering()
        return self.inner.invoke(principal, call, grant)
    async def ainvoke(self, principal, call, grant): return self.invoke(principal, call, grant)
    def confirm_termination(self, recovery): return True
