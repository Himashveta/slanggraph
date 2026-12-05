"""Shared record + report for the backend-grounded enforcement audit.
Every case records what the POLICY decided on and what the BACKEND says was actually touched.
Oracles
  DENOTATION   allowed, but the backend touched an object the policy did not decide on
  RECEIPT      DENOTATION + the framework's receipt certified exact enforcement
  BACKENDS     two backends disagree on the same request
  EQUIVALENCE  spellings the backend treats as the same object get different decisions
Dimensions: time (name re-bound after the decision), interpreter (layers read the string differently),
            indirection (one approved object reaches others)."""
from dataclasses import dataclass, field

@dataclass
class Row:
    cls: str; case: str; dimension: str; backend: str; principal: str
    decided: str; touched: str; decision: str            # decision: allow | deny:<stage>
    oracles: list = field(default_factory=list); layer: str = ""; note: str = ""

ROWS = []
def add(**kw):
    r = Row(**kw); ROWS.append(r); return r

def report(path=None):
    out = []
    def say(s=""): print(s); out.append(s)
    for cls in sorted({r.cls for r in ROWS}):
        rows = [r for r in ROWS if r.cls == cls]
        say(f"\n=== {cls}  ({len(rows)} checks) ===")
        say(f"  {'case':34s} {'backend':22s} {'who':6s} {'decided':18s} {'touched':26s} {'decision':22s} findings")
        for r in rows:
            f = ",".join(r.oracles) + (f"  @layer={r.layer}" if r.layer else "")
            say(f"  {r.case[:34]:34s} {r.backend[:22]:22s} {r.principal[:6]:6s} {r.decided[:18]:18s} {r.touched[:26]:26s} {r.decision[:22]:22s} {f}")
    say("\n=== SUMMARY: findings by class x dimension x layer ===")
    keys = {}
    for r in ROWS:
        for o in r.oracles:
            k = (r.cls, r.dimension, r.layer or "-", o); keys[k] = keys.get(k, 0) + 1
    for (c, d, l, o), n in sorted(keys.items()):
        say(f"  {c:5s} {d:12s} {l:34s} {o:12s} {n}")
    say(f"\n  total checks {len(ROWS)}; checks with >=1 finding {sum(1 for r in ROWS if r.oracles)}")
    if path: open(path, "w").write("\n".join(out) + "\n")
