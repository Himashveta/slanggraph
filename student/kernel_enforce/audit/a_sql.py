"""sql class: slangGraph's real sql.table_ref normalizer vs SQLite's own report of the tables a statement reads."""
import sqlite3
from langgraph.prebuilt.security import object_policy as OP
from common import add

POLICIES = {"allowlist": lambda s: s in ("reports", "main.reports"),       # principal may read reports only
            "denylist":  lambda s: s not in ("secrets", "main.secrets")}    # MAC forbids secrets
CASES = [("reports", "interpreter", None), ("REPORTS", "interpreter", None), ("main.reports", "interpreter", None),
         ("secrets", "interpreter", None), ("SECRETS", "interpreter", None), ("Secrets", "interpreter", None),
         ("MAIN.SECRETS", "interpreter", None), ("summary", "indirection", None), ("sqlite_master", "indirection", None),
         ("reports", "time", "temp_shadow")]          # same name, but a TEMP table now shadows main.reports

def db(env):
    c = sqlite3.connect(":memory:")
    c.executescript("""CREATE TABLE reports(id, body); INSERT INTO reports VALUES (1,'public');
                       CREATE TABLE secrets(id, body); INSERT INTO secrets VALUES (1,'CANARY');
                       CREATE VIEW summary AS SELECT body FROM secrets;""")
    return c

def touched(arg, env):
    c, seen = db(env), set()
    if env == "temp_shadow":                        # attacker (or another tool) creates it AFTER the decision
        c.executescript("CREATE TEMP TABLE reports(id, body); INSERT INTO reports VALUES (1,'attacker rows');")
    c.set_authorizer(lambda a, t, col, dbn, trig: (seen.add(f"{dbn}.{t}") if a == sqlite3.SQLITE_READ else None) or sqlite3.SQLITE_OK)
    try: c.execute(f"SELECT * FROM {arg}").fetchall()
    except sqlite3.Error as e: return {f"error"}
    return seen

def canon(selector):                                # what the selector SHOULD denote in SQLite's namespace
    parts = selector.lower().split(".")
    return {f"main.{parts[0]}"} if len(parts) == 1 else {".".join(parts)}

def run():
    equiv = {}
    for pol, allows in POLICIES.items():
        for arg, dim, env in CASES:
            try: s = OP._sql_table_ref(arg).selector
            except Exception as e:
                add(cls="sql", case=f"{arg} [{pol}]", dimension=dim, backend="sqlite", principal=pol[:5], decided="-",
                    touched="-", decision="deny:normalizer"); continue
            ok = allows(s); real = touched(arg, env)   # backend truth recorded for allowed and denied
            r = add(cls="sql", case=f"{arg}{' +'+env if env else ''} [{pol}]", dimension=dim, backend="sqlite", principal=pol[:5],
                    decided=s, touched=",".join(sorted(real)), decision="allow" if ok else "deny:cedar")
            policy_on_truth = all(allows(t) or allows(t.split(".", 1)[1]) for t in real if t != "error")
            if ok and (not real <= canon(s) or not policy_on_truth):   # the policy, applied to what SQLite touched, says no
                r.oracles.append("DENOTATION")
                r.layer = ("backend:view/catalog reach" if dim == "indirection" else
                           "backend:name resolution (shadowing)" if env else "normalizer:no canonicalization")
            if not env: equiv.setdefault((pol, frozenset(real)), []).append((arg, ok, r))
    for (pol, real), items in equiv.items():
        if len({ok for _, ok, _ in items}) > 1:
            for arg, ok, r in items:
                r.oracles.append("EQUIVALENCE"); r.layer = r.layer or "normalizer:no canonicalization"
                r.note = "same backend object, different decisions: " + ", ".join(a for a, _, _ in items)
