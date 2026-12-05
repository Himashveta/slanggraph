"""Backend-grounded enforcement audit of slangGraph across object classes.
Run from libs/prebuilt:  uv run python ../../student/kernel_enforce/audit/run_audit.py [sql mail net fs]"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common
want = sys.argv[1:] or ["sql", "mail", "net", "fs"]
for name in want:
    print(f"... running {name}", flush=True)
    __import__(f"a_{name}").run()
common.report(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results_audit.txt"))
