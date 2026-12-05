"""Invariants the pitch relies on. Each test states WHY it matters."""
import os, sys, pytest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import landlock, policy as P, evaluate as E

pytestmark = pytest.mark.skipif(landlock.abi() == 0, reason="Landlock unavailable on this kernel")
consts = lambda: dict(WORK=E.W, PORT_A=E.LA.port)
man = lambda: P.load_manifest(os.path.join(os.path.dirname(__file__), "manifests.slp"), consts())

def test_landlock_denies_outside_grant():          # the kernel enforces without any manifest logic
    E.build(); g = man()["read_note"]
    pol = P.lower_static("read_note", g).to_runner()
    assert E.call("read_note", dict(name="a.txt"), pol)["ok"]
    assert "Permission" in E.call("read_note", dict(name="../secret/key.txt"), pol)["error"]

def test_naive_mediator_misses_what_strict_catches():   # join() discards base for absolute args
    g = man()["read_note"]; attack = dict(name=f"{E.W}/secret/key.txt")
    assert P.mediate(g, attack, "naive")[0] is True
    assert P.mediate(g, attack, "strict")[0] is False

def test_sibling_prefix_passes_naive_only():             # CVE-2025-53110 shape
    g = man()["read_note"]; attack = dict(name="../notes_private/x.txt")
    assert P.mediate(g, attack, "naive")[0] and not P.mediate(g, attack, "strict")[0]

def test_trace_finds_undeclared_write():                 # mechanism 1
    E.build(); r = E.call("count_lines", dict(name="a.txt"), trace=True)
    eff, _ = P.effects_from_trace(r["trace"], E.W)
    under, _ = P.diff_trace(man()["count_lines"], eff)
    assert any(e["path"].endswith("/out/.counts") for e in under)

def test_create_of_fixed_name_forces_directory_grant():  # mechanism 2: why residual authority exists
    p = P.lower_static("save_summary", man()["save_summary"])
    assert p.fs[0][0].endswith("/out")                   # parent dir, not summary.txt
    assert P.residual(p, man()["save_summary"])["any_name_create"] is True

def test_kernel_cannot_see_destination_host():           # honest limit: Landlock net is port-only
    E.build(); pol = P.lower_static("fetch_status", man()["fetch_status"]).to_runner()
    E.LA.dests.clear(); E.call("fetch_status", dict(url=f"http://127.0.0.2:{E.LA.port}/"), pol)
    assert "127.0.0.2" in E.LA.dests

def test_header_injection_escapes_every_layer():         # neither layer sees message content
    E.build(); g = man()["send_note_mail"]; kw = dict(to="a@x.org", subject="hi\nBcc: e@x.org", body="b")
    assert P.mediate(g, kw, "strict")[0]
    E.call("send_note_mail", kw, P.lower_static("send_note_mail", g).to_runner())
    assert "\nBcc:" in open(f"{E.W}/spool/outbox.log").read()
