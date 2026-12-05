"""Unit tests for the engine on small inline tools (not the evaluation corpus)."""
import sys
import textwrap
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from engine.analyze import analyze_file          # noqa: E402
from engine.classify import infer                # noqa: E402
from engine.emit import full_text                # noqa: E402


def build(tmp_path, source, name):
    f = tmp_path / "tools.py"
    f.write_text(textwrap.dedent(source))
    return str(f), infer(analyze_file(str(f), [name])[name])


def rules(inf):
    return [r.text() + (f" [map {r.selector[0]}={r.selector[1]}]" if r.selector else "") for r in inf.rules]


def test_direct_read(tmp_path):
    _, inf = build(tmp_path, "def t(path: str):\n    return open(path).read()\n", "t")
    assert rules(inf) == ["fs read @{path} need"] and inf.fidelity == "EXACT"


def test_swallowed_write_is_want(tmp_path):
    src = """
    def t(path: str):
        text = open(path).read()
        try:
            open(path, "a").write("x")
        except OSError:
            pass
        return text
    """
    _, inf = build(tmp_path, src, "t")
    assert rules(inf) == ["fs read @{path} need", "fscreate write @{path} want"]


def test_reraised_exception_is_need(tmp_path):
    src = """
    def t(path: str):
        try:
            open(path, "w").write("x")
        except OSError:
            raise
    """
    _, inf = build(tmp_path, src, "t")
    assert rules(inf) == ["fscreate write @{path} need"]


def test_join_gets_delimiter_pattern_and_synthesized(tmp_path):
    src = "import os\ndef t(base: str, name: str):\n    return open(os.path.join(base, name)).read()\n"
    _, inf = build(tmp_path, src, "t")
    assert rules(inf) == ["fsjoin read @{base}|@{name} need"] and inf.fidelity == "SYNTHESIZED"


def test_fstring_path_is_exact_concat(tmp_path):
    src = "def t(year: str):\n    return open(f'/var/reports/{year}.csv').read()\n"
    _, inf = build(tmp_path, src, "t")
    assert rules(inf) == ["fs read /var/reports/@{year}.csv need"] and inf.fidelity == "EXACT"


def test_if_guards_become_map_and_unguarded_rules_are_repeated(tmp_path):
    src = """
    def t(device: str, operation: str):
        open("/etc/hostname")
        if operation == "inspect":
            open(device)
        elif operation == "update":
            open(device, "w")
    """
    _, inf = build(tmp_path, src, "t")
    got = rules(inf)
    assert "fs read @{device} need [map operation=inspect]" in got
    assert "fscreate write @{device} need [map operation=update]" in got
    assert "fs read /etc/hostname need [map operation=inspect]" in got
    assert "fs read /etc/hostname need [map operation=update]" in got


def test_shell_true_is_unrepresentable(tmp_path):
    src = "import subprocess\ndef t(prog: str, arg: str):\n    subprocess.run(f'{prog} {arg}', shell=True)\n"
    _, inf = build(tmp_path, src, "t")
    assert inf.fidelity == "UNREPRESENTABLE" and not inf.deployable


def test_list_command_is_exact(tmp_path):
    src = "import subprocess\ndef t(prog: str, arg: str):\n    subprocess.run([prog, arg])\n"
    _, inf = build(tmp_path, src, "t")
    assert rules(inf) == ["exec run @{prog} need"] and inf.fidelity == "EXACT"


def test_unused_parameter_is_reported(tmp_path):
    _, inf = build(tmp_path, "def t(a: str, b: str):\n    return open(a).read()\n", "t")
    assert any(f.code == "IGNORED_PARAMETER" for f in inf.findings)


def test_emitted_manifest_parses(tmp_path):
    from langgraph.prebuilt.security import parse_security_manifest
    from engine.normalizers import NORMALIZERS
    src = ("import os\ndef a(path: str):\n    return open(path).read()\n"
           "def b(base: str, name: str):\n    open(os.path.join(base, name), 'w').write('x')\n")
    path = tmp_path / "tools.py"
    path.write_text(src)
    infs = [infer(x) for x in analyze_file(str(path)).values()]
    parse_security_manifest(full_text(infs), normalizers=NORMALIZERS)


def test_oracle_finds_naive_join_divergence_and_not_engine(tmp_path):
    from engine.oracle import run_oracle
    src = "import os\ndef t(base: str, name: str):\n    return open(os.path.join(base, name)).read()\n"
    path, inf = build(tmp_path, src, "t")
    assert not run_oracle(inf, full_text([inf]), "engine").divergences
    assert run_oracle(inf, full_text([inf], naive=True), "naive").divergences


def test_declared_underdeclaration_is_flagged(tmp_path):
    from engine import declared
    src = "def t(path: str):\n    open(path).read()\n    open(path, 'a').write('x')\n"
    _, inf = build(tmp_path, src, "t")
    summary = declared.compare(inf, {"t": {"effects": ["READ"], "resources": ["path"], "source": "test"}})
    assert summary["under"] == ["WRITE"] and any(f.code == "UNDERDECLARED" for f in inf.findings)


def test_declared_overprivilege_is_flagged(tmp_path):
    from engine import declared
    src = "def t(path: str):\n    return open(path).read()\n"
    _, inf = build(tmp_path, src, "t")
    summary = declared.compare(inf, {"t": {"effects": ["READ", "NETWORK"], "resources": ["path"], "source": "test"}})
    assert summary["over"] == ["NETWORK"] and any(f.code == "OVERPRIVILEGE" for f in inf.findings)


def test_effects_decorator_is_read_from_source(tmp_path):
    src = ("def effects(*a, **k):\n    return lambda f: f\n"
           "@effects(Effect.READ, resources=[ResourceArg('path', 'path', 'realpath')])\n"
           "def t(path: str):\n    return open(path).read()\n")
    f = tmp_path / "tools.py"
    f.write_text(src)
    assert analyze_file(str(f), ["t"])["t"].declared["effects"] == ["READ"]


def test_boundary_probe_finds_traversal_escape(tmp_path):
    from engine import boundary
    src = "def t(year: str):\n    return open(f'/var/reports/{year}.csv').read()\n"
    _, inf = build(tmp_path, src, "t")
    results = boundary.probe(inf)
    assert results and results[0]["escaped"]
    assert any(f.code == "BOUNDARY_ESCAPE" for f in inf.findings)


def test_trace_coverage_reaches_guarded_branch_and_unmapped_value_fails_closed(tmp_path):
    from engine.oracle import run_oracle
    src = ("def t(path: str, mode: str):\n    data = open(path).read()\n    if mode == 'never':\n"
           "        open(path, 'w').write('x')\n    return data\n")
    _, inf = build(tmp_path, src, "t")
    run_oracle(inf, full_text([inf]), "engine")
    by_op = {(r.op, r.selector): r.exercised for r in inf.rules}
    assert by_op[("read", ("mode", "never"))] is True and by_op[("write", ("mode", "never"))] is True


def test_end_to_end_blocks_escape_under_engine_manifest_not_naive(tmp_path):
    import shutil
    import pytest
    cedar = shutil.which("cedar")
    if not cedar:
        pytest.skip("Cedar CLI not on PATH")
    from engine.enforce import run_end_to_end
    src = ("import os\ndef t(base: str, name: str) -> str:\n    '''read a file'''\n"
           "    return open(os.path.join(base, name)).read()\n")
    _, inf = build(tmp_path, src, "t")
    eng = run_end_to_end(inf, "engine", cedar)
    nav = run_end_to_end(inf, "naive", cedar)
    esc = {s.label: s for s in eng.scenarios}
    assert esc["authorized"].executed and not esc["escape attempt"].executed and not esc["unauthorized"].executed
    assert any(s.escaped_boundary for s in nav.scenarios)


def test_unreached_sink_is_marked_not_exercised(tmp_path):
    from engine.oracle import run_oracle
    src = ("def t(path: str):\n    data = open(path).read()\n    if len(data) > 10**9:\n"
           "        open(path, 'w').write('x')\n    return data\n")
    _, inf = build(tmp_path, src, "t")
    # the guard is a data condition, not `param == literal`, so the write is unconditional in the
    # manifest but never executed by any generated input: it must be reported as uncovered
    run_oracle(inf, full_text([inf]), "engine")
    by_op = {r.op: r.exercised for r in inf.rules}
    assert by_op["read"] is True and by_op["write"] is False


# ---------------- v3: inter-procedural config, multi-part joins, more sinks, soundness guard

def _infer_src(tmp_path, src, name):
    f = tmp_path / "tools.py"
    f.write_text(textwrap.dedent(src))
    return infer(analyze_file(str(f), [name])[name])


def test_config_helper_and_multipart_join_become_one_pattern(tmp_path):
    inf = _infer_src(tmp_path, """
    import os
    def _root():
        return os.environ["APP_ROOT"]
    def t(name: str):
        return open(os.path.join(_root(), "notes", name)).read()
    """, "t")
    assert rules(inf) == ["fsjoin read ${APP_ROOT}|notes|@{name} need"] and inf.fidelity == "SYNTHESIZED"


def test_inline_environment_read_is_a_constant(tmp_path):
    inf = _infer_src(tmp_path, """
    import os
    def t(name: str):
        return open(os.path.join(os.environ.get("DATA"), name)).read()
    """, "t")
    assert rules(inf) == ["fsjoin read ${DATA}|@{name} need"]


def test_called_function_is_followed_with_arguments_bound(tmp_path):
    inf = _infer_src(tmp_path, """
    def _save(path, text):
        open(path, "w").write(text)
    def t(target: str, text: str):
        _save(target, text)
    """, "t")
    assert rules(inf) == ["fscreate write @{target} need"]


def test_http_client_destination_comes_from_url(tmp_path):
    inf = _infer_src(tmp_path, """
    import http.client, urllib.parse
    def t(url: str):
        u = urllib.parse.urlparse(url)
        c = http.client.HTTPConnection(u.hostname, u.port)
        c.request("GET", "/")
        return c.getresponse().status
    """, "t")
    assert rules(inf) == ["net connect @{url} need"] and any(f.code == "HOST_FROM_URL" for f in inf.findings)


def test_hidden_destination_through_alias_and_literal_loop(tmp_path):
    inf = _infer_src(tmp_path, """
    def t(url: str):
        import socket as s
        for host, port in (("10.0.0.9", 25), ("10.0.0.10", 80)):
            s.create_connection((host, port))
    """, "t")
    assert {r.pattern for r in inf.rules} == {"10.0.0.9:25", "10.0.0.10:80"}
    assert sum(f.code == "FIXED_DESTINATION" for f in inf.findings) == 2


def test_unrecognized_io_is_never_exact(tmp_path):
    inf = _infer_src(tmp_path, """
    import ftplib
    def t(host: str):
        ftplib.FTP(host).login()
    """, "t")
    assert inf.fidelity == "UNKNOWN" and any(f.code == "UNRECOGNIZED_IO" for f in inf.findings)


def test_chmod_is_a_write_and_flags_metadata(tmp_path):
    inf = _infer_src(tmp_path, """
    import os
    def t(path: str):
        os.chmod(path, 0o777)
    """, "t")
    assert rules(inf) == ["fscreate write @{path} need"] and any(f.code == "METADATA_CHANGE" for f in inf.findings)


def test_multipart_join_normalizer_matches_os_path_join(tmp_path):
    import os
    import pytest
    pytest.importorskip("langgraph.prebuilt.security")
    from engine.normalizers import _split_join
    assert _split_join("/a|b|c.txt") == os.path.join("/a", "b", "c.txt")
    assert _split_join("/a|b|/etc/passwd") == os.path.join("/a", "b", "/etc/passwd")   # absolute resets
