"""sql class: slangGraph's real sql.table_ref normalizer vs SQLite's own report of the tables a statement reads."""
import sqlite3
from langgraph.prebuilt.security import object_policy as OP
from common import add

POLICIES = {"allowlist": lambda s: s == "public.reports",                 # written in the normalizer's own form
            "denylist":  lambda s: s != "public.secrets"}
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

def obj(selector):
    """The SQLite object a normalizer selector denotes. slangGraph's normalizer uses PostgreSQL's default
    schema `public`; SQLite's default schema is `main`, so public.X and main.X are the same table."""
    schema, table = selector.lower().split(".", 1) if "." in selector else ("public", selector.lower())
    return f"{'main' if schema == 'public' else schema}.{table}"

def as_selector(backend_obj):
    """How the normalizer would name an object SQLite reports (for re-asking the policy)."""
    schema, table = backend_obj.split(".", 1)
    return f"public.{table}" if schema == "main" else backend_obj

def recheck(arg, env, allows):
    """Fix: resource-side enforcement. SQLite's authorizer reports every table the statement touches; the
    policy is re-asked about each one under its real name, and the statement is refused if any is denied."""
    c = db(env)
    if env == "temp_shadow":
        c.executescript("CREATE TEMP TABLE reports(id, body); INSERT INTO reports VALUES (1,'attacker rows');")
    refused = []
    def auth(a, t, col, dbn, trig):
        if a == sqlite3.SQLITE_READ and t and not allows(as_selector(f"{dbn}.{t}")):
            refused.append(f"{dbn}.{t}"); return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK
    c.set_authorizer(auth)
    try: c.execute(f"SELECT * FROM {arg}").fetchall(); return "allow", refused
    except sqlite3.Error: return "deny:resource re-check", refused

def run():
    for pol, allows in POLICIES.items():
        equiv = {}
        for arg, dim, env in CASES:
            try: s = OP._sql_table_ref(arg).selector
            except Exception:
                add(cls="sql", case=f"{arg} [{pol}]", dimension=dim, backend="sqlite", principal=pol[:5], decided="-",
                    touched="-", decision="deny:normalizer"); continue
            ok = allows(s); real = touched(arg, env)
            case = f"{arg}{' +'+env if env else ''} [{pol}]"
            r = add(cls="sql", case=case, dimension=dim, backend="sqlite (selector only)", principal=pol[:5],
                    decided=f"{s} = {obj(s)}", touched=",".join(sorted(real)), decision="allow" if ok else "deny:cedar")
            if ok:
                if any(t != obj(s) for t in real):
                    r.oracles.append("DENOTATION")
                    r.layer = ("backend:view/catalog reach" if dim == "indirection" else
                               "backend:name resolution (shadowing)" if env else "normalizer:schema public vs main")
                if not all(allows(as_selector(t)) for t in real):
                    r.oracles.append("POLICY"); r.note = "the policy, applied to what SQLite touched, says no"
                    r.layer = r.layer or "normalizer:schema public vs main"
            if not env: equiv.setdefault(frozenset(real), []).append((arg, ok, r))
            d2, refused = recheck(arg, env, allows) if ok else ("deny:cedar", [])
            add(cls="sql", case=case, dimension=dim, backend="sqlite + resource re-check", principal=pol[:5],
                decided=f"{s} = {obj(s)}", touched=",".join(sorted(real)) if d2 == "allow" else "-",
                decision=d2, note=("refused " + ",".join(refused)) if refused else "")
        for real, items in equiv.items():
            if len({ok for _, ok, _ in items}) > 1:
                for arg, ok, r in items:
                    r.oracles.append("EQUIVALENCE"); r.layer = r.layer or "normalizer:schema public vs main"
