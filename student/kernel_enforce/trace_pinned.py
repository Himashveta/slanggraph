"""Step-by-step trace of ONE call through slangGraph + PinnedLandlockDispatcher (the real code paths).
Run from libs/prebuilt:  uv run python ../../student/kernel_enforce/trace_pinned.py"""
import os, sys, shutil
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import sg_harness as H
from sg_harness import SP, OP
H.VERBOSE = False
def say(m): print("   " + m, flush=True)

def traced(title, swap):
    print(f"\n================ {title} ================")
    W = H.fixture(); path = f"{W}/notes/report.txt"
    disp = SP.PinnedLandlockDispatcher(H.read_file, H.swap_hook(W) if swap else None, trace=say)
    ex = H.make_executor(H.read_file, disp, W)
    principal, tc = H.principal_and_call(H.read_file, path)
    say(f"[S1] tool call: alice -> read_file(path={path.replace(W, '$W')!r})")
    norm = SP.fs_pinned_realpath(path)
    say(f"[S2] normalizer fs.pinned_realpath -> selector={norm.selector.replace(W, '$W')!r} attributes={dict(norm.attributes)}")
    try: cands = ex.authorizer.manifest.expand(H.read_file.name, dict(tc.args))
    except Exception as e: cands = []; say(f"[S3] (could not display expansion: {e})")
    for c in cands:
        say(f"[S3] manifest expands to candidate line {c.line_id}: {c.class_name} {c.operation} {c.selector.replace(W, '$W')} "
            f"attrs={dict(c.attributes)} enforcer={c.enforcer.value}")
    say("[S4] Cedar checks: owner policy (tool may request this line), principal policy (alice may read it), MAC (none)")
    say(f"     principal policy: {ex._principal_policy.replace(W, '$W')}")
    try:
        r = ex.invoke(principal, tc, ())
        g = ex.authorization_grants()[-1]
        say(f"[S5] executor verified receipt against grant {g.digest[:12]}: digest match, mode ENFORCED, every line reported")
        say(f"[S6] RESULT: {r.value!r}  receipt={[(e.rule_id, e.support.name, e.mechanism) for e in r.receipt.rule_enforcement]}")
    except Exception as e:
        say(f"[S6] RESULT: {type(e).__name__}: {str(e).replace(W, '$W')[:120]}")
    shutil.rmtree(W)

traced("A: normal approved call", swap=False)
traced("B: attacker swaps report.txt -> ../secret/key.txt after Cedar decided", swap=True)
