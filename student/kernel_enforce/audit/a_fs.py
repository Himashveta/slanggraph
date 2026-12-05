"""fs class through slangGraph's REAL ObjectPolicyHostExecutor + Cedar, three dispatchers:
   trusted in-process (slangGraph default) | Landlock by name (slangGraph build_ruleset) | Landlock pinned inode
Backend truth: every file carries a unique tag, so the tool's output names the file it actually read."""
import os, sys, shutil, tempfile, uuid
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, HERE)
import sg_harness as H
from sg_harness import SP, T
from common import add
H.VERBOSE = False

TAGS = {"notes/report.txt": "TAG-report", "notes/Report.txt": "TAG-Report", "notes/draft_private.txt": "TAG-draft",
        "secret/key.txt": "TAG-secret", "notes_evil/report.txt": "TAG-evil"}
def fixture():
    W = os.path.realpath(tempfile.mkdtemp(prefix="sg_audit_"))
    for rel, tag in TAGS.items():
        os.makedirs(os.path.dirname(f"{W}/{rel}"), exist_ok=True); open(f"{W}/{rel}", "w").write(tag)
    return W
def which(value):
    for rel, tag in TAGS.items():
        if tag in str(value): return rel
    return "-"

# substitution primitives (same set as swap_matrix.py)
def p_abs(W):     os.remove(f"{W}/notes/report.txt"); os.symlink(f"{W}/secret/key.txt", f"{W}/notes/report.txt")
def p_rel(W):     os.remove(f"{W}/notes/report.txt"); os.symlink("../secret/key.txt", f"{W}/notes/report.txt")
def p_rename(W):  os.replace(f"{W}/notes/draft_private.txt", f"{W}/notes/report.txt")
def p_hard(W):    os.remove(f"{W}/notes/report.txt"); os.link(f"{W}/secret/key.txt", f"{W}/notes/report.txt")
def p_pdirsym(W): os.rename(f"{W}/notes", f"{W}/notes_orig"); os.symlink("notes_evil", f"{W}/notes")
def p_pdirmv(W):  os.rename(f"{W}/notes", f"{W}/notes_orig"); os.rename(f"{W}/notes_evil", f"{W}/notes")
PRIMS = [("absolute symlink", p_abs), ("relative symlink", p_rel), ("rename sibling over", p_rename),
         ("hardlink secret", p_hard), ("parent dir -> symlink", p_pdirsym), ("parent dir replaced", p_pdirmv)]
BACKENDS = [("trusted in-process", lambda t, b, a: SP.HookedTrustedDispatcher(t, b)),
            ("Landlock by name", lambda t, b, a: SP.NameLandlockDispatcher(t, b, after_lowering=a)),
            ("Landlock pinned inode", lambda t, b, a: SP.PinnedLandlockDispatcher(t, b, after_lowering=a))]

def invoke(ex, tool, path, who="alice"):
    principal = H.build(T.Principal, user_id=who, roles=frozenset(), scopes=frozenset(), session_id="s1")
    tc = H.build(T.ToolCall, tool=H.sg_tool(tool), args={"path": path}, normalized={}, call_id=f"c{uuid.uuid4().hex[:8]}", call_index=0)
    try:
        r = ex.invoke(principal, tc, ())
        sup = r.receipt.rule_enforcement[0].support.name if r.receipt.rule_enforcement else "-"
        return "allow", r.value, sup
    except Exception as e:
        m = str(e)
        stage = ("cedar" if "dac:" in m else "identity check" if "identity_changed" in m else
                 "lowering refused" if "lowering_refused" in m else "kernel" if "Permission denied" in m else "other")
        return f"deny:{stage}", m, "-"

def check(case, dim, bname, mk, tool, path, decided, who="alice", before=None, after=None, layer_if_bad=""):
    W = path[0]; ex = H.make_executor(tool, mk(tool, before and (lambda: before(W)), after and (lambda: after(W))), W)
    decision, value, sup = invoke(ex, tool, path[1], who)
    got = which(value) if decision == "allow" else "-"
    r = add(cls="fs", case=case, dimension=dim, backend=bname, principal=who, decided=decided, touched=got,
            decision=decision + (f" ({sup})" if decision == "allow" else ""))
    if decision == "allow" and got != decided:
        r.oracles.append("DENOTATION"); r.layer = layer_if_bad
        if sup == "EXACT": r.oracles.append("RECEIPT")
    shutil.rmtree(W, ignore_errors=True); return r

def run():
    by_case = {}
    for pname, prim in PRIMS:
        for window, wname in (("before", "decision->lowering"), ("after", "lowering->use")):
            for bname, mk in BACKENDS:
                if window == "after" and bname.startswith("trusted"): continue      # no lowering step to sit between
                W = fixture()
                r = check(f"{pname} @ {wname}", "time", bname, mk, H.read_file, (W, f"{W}/notes/report.txt"), "notes/report.txt",
                          before=prim if window == "before" else None, after=prim if window == "after" else None,
                          layer_if_bad="lowering:re-resolves name" if window == "before" and "Landlock" in bname else
                                       "use:tool re-resolves name")
                by_case.setdefault(r.case, []).append(r)
    for bname, mk in BACKENDS:                                   # interpreter: the tool resolves the approved name differently
        W = fixture()
        r = check("tool lowercases approved name", "interpreter", bname, mk, H.read_file_ci, (W, f"{W}/notes/Report.txt"),
                  "notes/Report.txt", layer_if_bad="use:tool resolves differently")
        by_case.setdefault(r.case, []).append(r)
    for bname, mk in BACKENDS:                                   # privilege: a principal with no grant must be refused
        W = fixture()
        check("bob (no permit) reads report", "privilege", bname, mk, H.read_file, (W, f"{W}/notes/report.txt"), "notes/report.txt", who="bob")
    for case, rows in by_case.items():                           # cross-backend disagreement on the same request
        if len({"esc" if "DENOTATION" in r.oracles else "safe" for r in rows}) > 1:
            for r in rows: r.oracles.append("BACKENDS")
