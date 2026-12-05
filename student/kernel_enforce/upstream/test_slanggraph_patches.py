"""Before/after tests for patch_slanggraph.py, run against slangGraph's own code.
Each test FAILS on unpatched slangGraph and PASSES after the patch (except where the kernel can't show it: skipped).
  cd ~/slanggraph/libs/prebuilt && uv run pytest -q ../../student/kernel_enforce/upstream/test_slanggraph_patches.py"""
import ctypes, os, signal, socket, tempfile, time
import pytest
from langgraph.prebuilt.security import landlock as SL
from langgraph.prebuilt.security import object_policy as OP
from langgraph.prebuilt.security import _linux_worker as LW
from langgraph.prebuilt.security.enforcement import AuthorityDomain, GrantRule

ABI = SL.probe_landlock_abi()
libc = ctypes.CDLL(None, use_errno=True)
pytestmark = pytest.mark.skipif(ABI < 1, reason="Landlock unavailable")


def _tree():
    d = os.path.realpath(tempfile.mkdtemp(prefix="sgpatch_", dir=os.path.expanduser("~")))
    os.makedirs(f"{d}/notes"); os.makedirs(f"{d}/secret")
    open(f"{d}/notes/report.txt", "w").write("public")
    open(f"{d}/secret/key.txt", "w").write("SECRET")
    return d


def _rule(path, identity):
    return GrantRule(rule_id="r1", domain=AuthorityDomain.FILESYSTEM, operation="read", selector=path,
                     conditions={"identity": identity})


def _child(fn):
    """Run fn in a forked child; return the text it reports (or the signal that killed it)."""
    r, w = os.pipe(); pid = os.fork()
    if pid == 0:
        os.close(r)
        try: msg = fn()
        except OSError as e: msg = f"denied:{e.errno}"
        except BaseException as e: msg = f"error:{type(e).__name__}"
        os.write(w, str(msg).encode()); os._exit(0)
    os.close(w); out = os.read(r, 200).decode(); _, st = os.waitpid(pid, 0); os.close(r)
    return out or (f"killed:{os.WTERMSIG(st)}" if os.WIFSIGNALED(st) else "no-output")


# ---------------- patch 1: identity check in lowering
def test_lowering_refuses_object_substituted_after_decision():
    d = _tree(); path = f"{d}/notes/report.txt"
    st = os.stat(path); identity = {"dev": str(st.st_dev), "ino": str(st.st_ino)}     # recorded at decision
    os.remove(path); os.symlink("../secret/key.txt", path)                             # attacker swaps
    with pytest.raises(OSError):
        SL.build_ruleset([_rule(path, identity)], abi=ABI)


def test_lowering_accepts_unchanged_object():
    d = _tree(); path = f"{d}/notes/report.txt"
    st = os.stat(path)
    rs = SL.build_ruleset([_rule(path, {"dev": str(st.st_dev), "ino": str(st.st_ino)})], abi=ABI)
    rs.close()


# ---------------- patch 3: truncate below Landlock ABI 3
@pytest.mark.skipif(ABI >= 3, reason="Landlock controls truncation on this kernel")
def test_worker_seccomp_denies_truncate_below_abi3():
    d = _tree(); victim = f"{d}/secret/key.txt"
    out = _child(lambda: (LW._apply_seccomp(), os.truncate(victim, 0), "allowed")[-1])
    assert out.startswith("denied") or out.startswith("killed"), out
    assert os.path.getsize(victim) == len("SECRET")


@pytest.mark.skipif(ABI >= 3, reason="Landlock controls truncation on this kernel")
def test_worker_seccomp_allows_truncate_when_requested():
    d = _tree(); victim = f"{d}/notes/report.txt"
    out = _child(lambda: (LW._apply_seccomp(allow_truncate=True), os.truncate(victim, 0), "allowed")[-1])
    assert out == "allowed", out


# ---------------- patch 2: scope bits
def test_build_ruleset_still_works_on_this_kernel():
    d = _tree(); path = f"{d}/notes/report.txt"
    rs = SL.build_ruleset([GrantRule(rule_id="r1", domain=AuthorityDomain.FILESYSTEM, operation="read", selector=path)], abi=ABI)
    rs.close()


@pytest.mark.skipif(ABI < 6, reason="Landlock scoping needs ABI 6 (Linux 6.12)")
def test_scoped_ruleset_blocks_signals_to_other_processes():
    d = _tree(); path = f"{d}/notes/report.txt"
    sleeper = os.fork()
    if sleeper == 0: time.sleep(30); os._exit(0)
    rs = SL.build_ruleset([GrantRule(rule_id="r1", domain=AuthorityDomain.FILESYSTEM, operation="read", selector=path)], abi=ABI)
    def go():
        if libc.prctl(38, 1, 0, 0, 0) or libc.syscall(446, rs.fd, 0): raise RuntimeError("restrict failed")
        os.kill(sleeper, signal.SIGKILL); return "allowed"
    out = _child(go); rs.close()
    try: os.kill(sleeper, signal.SIGKILL)
    except OSError: pass
    os.waitpid(sleeper, 0)
    assert out.startswith("denied"), out


# ---------------- patch 4: SQLite normalizer
def test_sqlite_normalizer_gives_one_name_per_table():
    norm = OP._BUILTIN_NORMALIZERS["sql.sqlite_table_ref"]
    assert {norm(v).selector for v in ("reports", "REPORTS", "main.reports", "Main.Reports")} == {"main.reports"}
    assert norm("temp.reports").selector == "temp.reports"
    with pytest.raises(ValueError):
        norm("public.reports")


def test_existing_postgres_normalizer_unchanged():
    assert OP._sql_table_ref("reports").selector == "public.reports"
