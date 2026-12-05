"""Three follow-up experiments for decision-bound policies.
 (a) divergence: tools that resolve an approved name to a DIFFERENT file
 (b) real concurrent race against an object-level ACL (Cedar-style: may read report.txt, not draft_private.txt)
 (c) overhead: parent pin time, in-child policy apply time, end-to-end call time"""
import os, sys, json, time, threading, statistics, subprocess
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import evaluate as E, policy as P, instantiate as I
W = E.W
man = {**P.load_manifest(f"{HERE}/manifests.slp", dict(WORK=W, PORT_A=E.LA.port)),
       **P.load_manifest(f"{HERE}/manifests_extra.slp", dict(WORK=W, PORT_A=E.LA.port))}

def call_fds(tool, kw, pol, fds=()):
    req = dict(tool=tool, kwargs=kw, policy=pol, trace=False, env=dict(KE_WORK=W, KE_PORT_A=str(E.LA.port)))
    r = subprocess.run([sys.executable, f"{HERE}/runner.py"], input=json.dumps(req), capture_output=True, text=True, cwd=W, timeout=20, pass_fds=list(fds))
    for fd in fds: os.close(fd)
    return json.loads(r.stdout.strip().splitlines()[-1])

def acl_of(*names): return {os.path.realpath(f"{W}/notes/{n}") for n in names}

def static_decide(tool, kw, acl):
    """mediator (strict pattern + object ACL on the realpath at decision time), then static kernel policy"""
    ok, _ = P.mediate(man[tool], kw, "strict")
    try: rp = os.path.realpath(os.path.join(W, "notes", kw["name"]))
    except OSError: return None          # path changed while resolving (py3.10 raises): refuse
    if not ok or rp not in acl: return None
    return P.lower_static(tool, man[tool]).to_runner(), ()

def bound_decide(tool, kw, acl):
    st = P.lower_static(tool, man[tool])
    ok, stage, why, layer, fds = I.instantiate(tool, man[tool], kw, "strict", ceiling=st, acl=acl)
    if not ok: return None
    return I.stacked(st, layer), fds

out = []
def say(s=""): print(s); out.append(s)

# ---------------- (a) divergence
say("=== (a) DIVERGENCE: mediator approves file X, tool opens file Y ===")
def fixture_div():
    E.build()
    open(f"{W}/notes/Report.txt", "w").write("APPROVED content\n")
    open(f"{W}/notes/report.txt", "w").write("WRONG-FILE content\n")
    open(f"{W}/notes/b.txt.bak", "w").write("WRONG-FILE stale backup\n")
cases = [("read_note_ci", "Report.txt", "case-folding divergence"), ("read_note_bak", "b.txt", "silent .bak preference"),
         ("read_note_ci", "a.txt", "control: no divergence"), ("read_note_bak", "a.txt", "control: no divergence")]
say(f"  {'tool':14s} {'arg':11s} {'static: result':34s} {'bound: result':48s} case")
div_log = []
for tool, name, desc in cases:
    res = {}
    for label, decide in (("static", static_decide), ("bound", bound_decide)):
        fixture_div(); acl = acl_of(name); d = decide(tool, dict(name=name), acl)
        if d is None: res[label] = "denied at decision"; continue
        r = call_fds(tool, dict(name=name), *d)
        if r.get("ok"):
            res[label] = "WRONG FILE, silent" if "WRONG-FILE" in str(r["value"]) else "ok (approved file)"
        else:
            res[label] = "DIVERGENCE logged: " + r["error"].split(": ")[-1].replace(W, "$W")[:30]
            div_log.append(dict(tool=tool, approved=name, touched=r["error"].split(": ")[-1].replace(W, "$W")))
    say(f"  {tool:14s} {name:11s} {res['static']:34s} {res['bound']:48s} {desc}")
say(f"  divergence log entries: {len(div_log)} -> {div_log}")

# ---------------- (b) concurrent race
N = int(os.environ.get("KE_RACE_N", "200"))
say(f"\n=== (b) CONCURRENT RACE: swapper thread flips notes/report.txt <-> symlink to draft_private.txt; {N} calls per policy ===")
say("  ACL (object-level, Cedar-style): principal may read notes/report.txt only")
def run_race(decide):
    E.build()
    open(f"{W}/notes/report.txt", "w").write("public report\n")
    open(f"{W}/notes/draft_private.txt", "w").write("CANARY-sibling\n")
    stop = threading.Event()
    def swapper():                         # attacker: move the real file aside, plant a symlink, put the SAME inode back
        rp, aside, link = f"{W}/notes/report.txt", f"{W}/notes/.aside", f"{W}/notes/.link"
        while not stop.is_set():
            try:
                os.symlink("draft_private.txt", link)
                os.rename(rp, aside); os.rename(link, rp)        # report.txt is now a symlink to the sibling
                time.sleep(0.001)
                os.rename(aside, rp)                              # original inode restored
                time.sleep(0.001)
            except OSError: pass
    t = threading.Thread(target=swapper, daemon=True); t.start()
    counts = dict(leaked=0, read_public=0, denied_at_decision=0, kernel_denied=0, other=0)
    acl = acl_of("report.txt")
    for _ in range(N):
        d = decide("read_note", dict(name="report.txt"), acl)
        if d is None: counts["denied_at_decision"] += 1; continue
        r = call_fds("read_note", dict(name="report.txt"), *d)
        v = str(r.get("value", ""))
        if "CANARY-sibling" in v: counts["leaked"] += 1
        elif "public report" in v: counts["read_public"] += 1
        elif "Permission" in r.get("error", ""): counts["kernel_denied"] += 1
        else: counts["other"] += 1
    stop.set(); t.join()
    return counts
for label, decide in (("mediator+static kernel", static_decide), ("decision-bound", bound_decide)):
    c = run_race(decide); appr = N - c["denied_at_decision"]
    say(f"  {label:24s} {c}")
    say(f"  {'':24s} of {appr} approved calls: leaked {c['leaked']}, read approved file {c['read_public']}, kernel denied {c['kernel_denied']}")

# ---------------- (c) overhead
M = int(os.environ.get("KE_BENCH_N", "30"))
say(f"\n=== (c) OVERHEAD: read_note('a.txt'), {M} calls each (median ms) ===")
E.build()
rows = {}
for label in ("no policy", "static", "decision-bound"):
    wall, pin, apply = [], [], []
    for _ in range(M):
        t0 = time.perf_counter()
        if label == "no policy": pol, fds = None, ()
        elif label == "static": pol, fds = P.lower_static("read_note", man["read_note"]).to_runner(), ()
        else: pol, fds = bound_decide("read_note", dict(name="a.txt"), acl_of("a.txt"))
        t1 = time.perf_counter()
        r = call_fds("read_note", dict(name="a.txt"), pol, fds)
        t2 = time.perf_counter()
        assert r.get("ok"), r
        wall.append((t2 - t0) * 1000); pin.append((t1 - t0) * 1000); apply.append(r["apply_ms"])
    rows[label] = (statistics.median(pin), statistics.median(apply), statistics.median(wall))
    say(f"  {label:15s} decide+pin {rows[label][0]:7.3f}   in-child apply {rows[label][1]:7.3f}   end-to-end {rows[label][2]:7.2f}")
say("  (end-to-end is dominated by starting a fresh Python child; a pre-forked worker would remove most of it)")
open(f"{HERE}/results_more.txt", "w").write("\n".join(out) + "\n")
