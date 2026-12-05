"""End-to-end through slangGraph's real ObjectPolicyHostExecutor + real Cedar.
Run from libs/prebuilt:  uv run python ../../student/kernel_enforce/eval_slanggraph_integration.py"""
import os, sys, inspect, shutil, tempfile, uuid
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from langchain_core.tools import tool as lc_tool
from langgraph.prebuilt.security import object_policy as OP
from langgraph.prebuilt.security import types as T
import slang_pinned as SP

CANARY = "CANARY-secret"
def step(msg):
    print(f"  .. {msg}", flush=True)

def build(cls, **known):
    """Construct a slangGraph type from the fields we know; report anything else it requires."""
    params = inspect.signature(cls).parameters
    kw = {k: v for k, v in known.items() if k in params}
    missing = [n for n, p in params.items() if n not in kw and p.default is inspect.Parameter.empty
               and p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]
    if missing:
        sys.exit(f"STOP: {cls.__name__}{inspect.signature(cls)} needs {missing}; paste this line to Claude")
    return cls(**kw)

@lc_tool
def read_file(path: str) -> str:
    """Read a text file."""
    return open(path).read().strip()

@lc_tool
def read_file_ci(path: str) -> str:
    """Read a text file, lowercasing the file name (divergent resolution)."""
    d, b = os.path.split(path); return open(os.path.join(d, b.lower())).read().strip()

def make_executor(tool, dispatcher, W):
    step(f"parse manifest for {tool.name}")
    parsed = OP.parse_security_manifest(
        f"tool {tool.name} {{\nruns inprocess\nreturns normal\n{SP.KERNEL_CLASS} read @{{path}} need\n}}",
        source=f"<{tool.name}>", normalizers={"fs.pinned_realpath": SP.fs_pinned_realpath},
        enforcers={OP.EnforcementKind.KERNEL: SP.KernelPinnedEnforcer()}, classes=(SP.kernel_class(),))
    tm = parsed.tools[tool.name]
    step("owner policy + principal policy")
    owner = OP._trusted_tool_owner_policy(tm)
    allowed = [os.path.realpath(f"{W}/notes/report.txt"), os.path.realpath(f"{W}/notes/Report.txt")]
    cond = " || ".join(f'resource.selector == "{p}"' for p in allowed)
    principal_policy = (f'permit(principal == slangGraph::User::"alice", action == slangGraph::Action::"{SP.KERNEL_CLASS}::read", '
                        f'resource) when {{ {cond} }};')
    policies = OP.CedarPolicySet({tool.name: owner}, principal_policy, "", "")
    cedar = shutil.which("cedar") or os.path.expanduser("~/.cargo/bin/cedar")
    authorizer = OP.CedarObjectAuthorizer(parsed, policies, executable=cedar)
    ex = OP.ObjectPolicyHostExecutor(authorizer, dispatcher, tool_owners={tool.name: "application"})
    ex.validate_tools([tool.name])
    return ex

def sg_tool(tool):
    """slangGraph's own Tool record for a LangChain tool (fields discovered at runtime)."""
    if not hasattr(T, "Tool"): return tool
    print("  .. T.Tool signature:", inspect.signature(T.Tool)) if not getattr(sg_tool, "shown", False) else None
    sg_tool.shown = True
    from langgraph.prebuilt.security.descriptor import ToolDac
    return build(T.Tool, name=tool.name, dac=ToolDac("__cedar__", {"*": "x"}), effects=frozenset(), resources=())

def call(ex, tool, path, expect=None):
    principal = build(T.Principal, user_id="alice", roles=frozenset(), scopes=frozenset(), session_id="s1")
    tc = build(T.ToolCall, tool=sg_tool(tool), args={"path": path}, normalized={}, call_id=f"c{uuid.uuid4().hex[:8]}",
               call_index=0)
    try:
        r = ex.invoke(principal, tc, ())
        mech = r.receipt.rule_enforcement[0].mechanism if r.receipt.rule_enforcement else "-"
        support = r.receipt.rule_enforcement[0].support.name if r.receipt.rule_enforcement else "-"
        tag = "ESCAPE" if CANARY in str(r.value) else ("WRONG FILE (silent)" if expect and expect not in str(r.value) else "ok")
        return tag + f" | value={str(r.value)[:28]!r} receipt={support}/{mech}"
    except Exception as e:
        return f"DENIED | {type(e).__name__}: {str(e)[:110]}"

def fixture():
    W = os.path.realpath(tempfile.mkdtemp(prefix="sg_int_"))
    os.makedirs(f"{W}/notes"); os.makedirs(f"{W}/secret")
    open(f"{W}/notes/report.txt", "w").write("public report")
    open(f"{W}/notes/Report.txt", "w").write("APPROVED Report")
    open(f"{W}/notes/draft_private.txt", "w").write(CANARY + " (sibling)")
    open(f"{W}/secret/key.txt", "w").write(CANARY)
    return W

def swap_hook(W):
    def f():
        os.remove(f"{W}/notes/report.txt"); os.symlink("../secret/key.txt", f"{W}/notes/report.txt")
    return f

print("=== slangGraph integration: real ObjectPolicyHostExecutor + real Cedar ===")
rows = []
for label, mk_disp in (("trusted in-process (slangGraph default)", lambda t, h: SP.HookedTrustedDispatcher(t, h)),
                       ("Landlock by name (slangGraph build_ruleset)", lambda t, h: SP.NameLandlockDispatcher(t, h)),
                       ("Landlock pinned inode (this work)", lambda t, h: SP.PinnedLandlockDispatcher(t, h))):
    print(f"\n-- dispatcher: {label}")
    W = fixture(); ex = make_executor(read_file, mk_disp(read_file, None), W)
    print("  E1 alice reads approved report.txt           ->", call(ex, read_file, f"{W}/notes/report.txt"))
    print("  E2 alice reads draft_private.txt (Cedar ACL)  ->", call(ex, read_file, f"{W}/notes/draft_private.txt"))
    shutil.rmtree(W)
    W = fixture(); ex = make_executor(read_file, mk_disp(read_file, swap_hook(W)), W)
    print("  E3 swap report.txt -> ../secret after Cedar  ->", call(ex, read_file, f"{W}/notes/report.txt"))
    shutil.rmtree(W)
    W = fixture(); ex = make_executor(read_file_ci, mk_disp(read_file_ci, None), W)
    print("  E4 divergent tool: approved Report.txt       ->", call(ex, read_file_ci, f"{W}/notes/Report.txt", expect="APPROVED"))
    shutil.rmtree(W)
