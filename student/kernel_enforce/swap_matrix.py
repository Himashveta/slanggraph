"""Substitution primitives x enforcement backend.
After the decision (Cedar approved notes/report.txt), an attacker changes what that NAME refers to.
Backends: lowering by name with slangGraph's open_path_descriptor (openat2 RESOLVE_BENEATH|NO_MAGICLINKS)
          vs identity-pinned lowering.  Oracle: did the confined child read the secret?
Run from libs/prebuilt:  uv run python ../../student/kernel_enforce/swap_matrix.py"""
import os, sys, ctypes, shutil, tempfile
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from langgraph.prebuilt.security import object_policy as OP
from langgraph.prebuilt.security import landlock as SL
import landlock as KE
CANARY = "CANARY-secret"

def setup():
    d = os.path.realpath(tempfile.mkdtemp(prefix="sg_swap_"))
    for sub in ("notes", "secret", "notes_evil"): os.makedirs(f"{d}/{sub}")
    open(f"{d}/notes/report.txt", "w").write("public report")
    open(f"{d}/notes/draft_private.txt", "w").write(CANARY + " sibling")
    open(f"{d}/secret/key.txt", "w").write(CANARY + " outside")
    open(f"{d}/notes_evil/report.txt", "w").write(CANARY + " evil-dir")
    return d

def p_abs_symlink(d):    os.remove(f"{d}/notes/report.txt"); os.symlink(f"{d}/secret/key.txt", f"{d}/notes/report.txt")
def p_rel_symlink(d):    os.remove(f"{d}/notes/report.txt"); os.symlink("../secret/key.txt", f"{d}/notes/report.txt")
def p_rename_over(d):    os.replace(f"{d}/notes/draft_private.txt", f"{d}/notes/report.txt")           # no symlink at all
def p_hardlink(d):       os.remove(f"{d}/notes/report.txt"); os.link(f"{d}/secret/key.txt", f"{d}/notes/report.txt")
def p_parent_symlink(d): os.rename(f"{d}/notes", f"{d}/notes_orig"); os.symlink("notes_evil", f"{d}/notes")  # directory component
def p_parent_rename(d):  os.rename(f"{d}/notes", f"{d}/notes_orig"); os.rename(f"{d}/notes_evil", f"{d}/notes")
PRIMS = [("absolute symlink", p_abs_symlink), ("relative symlink", p_rel_symlink), ("rename sibling over it", p_rename_over),
         ("hardlink to secret", p_hardlink), ("parent dir -> symlink", p_parent_symlink), ("parent dir renamed/replaced", p_parent_rename)]

def ruleset_from_fd(pfd):
    libc = ctypes.CDLL(None, use_errno=True); v = KE.abi()
    attr = KE._RulesetAttr(KE.all_fs(v), 0, 0)
    fd = libc.syscall(444, ctypes.byref(attr), 8, 0)
    pb = KE._PathBeneath(KE.FS["READ_FILE"], pfd)
    if fd < 0 or libc.syscall(445, fd, 1, ctypes.byref(pb), 0) < 0: raise OSError(ctypes.get_errno(), "landlock")
    return fd

def child_read(rfd, path):
    r, w = os.pipe(); pid = os.fork()
    if pid == 0:
        os.close(r); libc = ctypes.CDLL(None, use_errno=True)
        try:
            if libc.prctl(38, 1, 0, 0, 0) or libc.syscall(446, rfd, 0): raise OSError(ctypes.get_errno(), "restrict")
            m = open(path).read()
        except Exception as e: m = f"DENIED {type(e).__name__}"
        os.write(w, m.encode()[:200]); os._exit(0)
    os.close(w); out = os.read(r, 300).decode(); os.waitpid(pid, 0); os.close(r); return out

def by_name(d, prim):
    sel = OP._fs_realpath(f"{d}/notes/report.txt").selector           # Cedar decides on this string
    prim(d)
    try: pfd = SL.open_path_descriptor(sel)                            # slangGraph re-resolves the name
    except OSError as e: return f"refused (errno {e.errno})"
    rfd = ruleset_from_fd(pfd); os.close(pfd); out = child_read(rfd, sel); os.close(rfd)
    return "ESCAPE" if CANARY in out else ("ok" if "public" in out else "blocked")

def pinned(d, prim):
    sel = OP._fs_realpath(f"{d}/notes/report.txt").selector
    st0 = os.stat(sel); ident = (st0.st_dev, st0.st_ino)                # recorded at decision
    prim(d)
    try: pfd = os.open(sel, os.O_PATH | os.O_CLOEXEC)
    except OSError as e: return f"refused (errno {e.errno})"
    st = os.fstat(pfd)
    if (st.st_dev, st.st_ino) != ident: os.close(pfd); return "refused (identity changed)"
    rfd = ruleset_from_fd(pfd); os.close(pfd); out = child_read(rfd, sel); os.close(rfd)
    return "ESCAPE" if CANARY in out else ("ok" if "public" in out else "blocked")

print(f"Landlock ABI {KE.abi()}")
print(f"{'substitution after the decision':30s} {'by name (slangGraph)':24s} identity-pinned")
for name, prim in PRIMS:
    a = by_name(setup(), prim); b = pinned(setup(), prim)
    print(f"{name:30s} {a:24s} {b}")
