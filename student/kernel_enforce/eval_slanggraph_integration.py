"""End-to-end through slangGraph's real ObjectPolicyHostExecutor + real Cedar.
Run from libs/prebuilt:  uv run python ../../student/kernel_enforce/eval_slanggraph_integration.py"""
import os, sys, shutil
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from sg_harness import *

print("=== slangGraph integration: real ObjectPolicyHostExecutor + real Cedar ===")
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
