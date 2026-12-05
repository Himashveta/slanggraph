"""Policy-normalizer vs backend differentials, using slangGraph's REAL normalizers.
Run from libs/prebuilt:  uv run python ../../student/kernel_enforce/diff/normalizer_diff.py
Policy side : the selector Cedar decides on (NormalizedObject.selector from slangGraph's normalizer)
Backend side: what the resource actually acts on
   sql : SQLite authorizer callback -> every table the statement reads
   mail: Python's email/smtplib address parsing -> every domain a message built by a tool would reach"""
import sqlite3, email.utils
from langgraph.prebuilt.security import object_policy as OP

def sel(fn, v):
    try: return fn(v).selector
    except Exception as e: return f"REJECT({type(e).__name__})"

# ---------------- sql
print("=== sql.table_ref ===   policy example: permit reports; MAC-forbid selector == \"secrets\"")
def sql_db():
    c = sqlite3.connect(":memory:")
    c.executescript("""CREATE TABLE reports(id, body); INSERT INTO reports VALUES (1,'public');
                       CREATE TABLE secrets(id, body); INSERT INTO secrets VALUES (1,'CANARY');
                       CREATE VIEW summary AS SELECT body FROM secrets;""")
    return c
def sql_touched(arg):
    c, seen = sql_db(), set()
    c.set_authorizer(lambda a, t, col, dbn, trig: (seen.add(f"{dbn}.{t}") if a == sqlite3.SQLITE_READ else None) or sqlite3.SQLITE_OK)
    try: c.execute(f"SELECT * FROM {arg}").fetchall()
    except sqlite3.Error as e: return {f"error:{e}"}
    return seen
n = 0
for arg in ["reports", "secrets", "SECRETS", "Secrets", "main.secrets", "MAIN.SECRETS", "summary", "sqlite_master"]:
    s = sel(OP._sql_table_ref, arg)
    allowed = not s.startswith("REJECT") and s not in ("secrets", "main.secrets")
    real = sql_touched(arg) if not s.startswith("REJECT") else set()
    bad = allowed and any(x.endswith(".secrets") or x.endswith(".sqlite_master") for x in real)
    n += bad
    print(f"  {arg:15s} selector={s:16s} cedar={'allow' if allowed else 'deny ':5s} backend reads={sorted(real)}  {'<-- DIFFERENTIAL' if bad else ''}")
print(f"  differentials: {n}")

# ---------------- mail
print("\n=== mail.domain ===   policy example: permit only selector == \"example.org\"")
CASES = ["bob@example.org", "BOB@EXAMPLE.ORG", "bob@example.org.", "bob@evil.com", "bob@example.org,eve@evil.com",
         '"bob@example.org"@evil.com', "bob@example.org <eve@evil.com>", "eve@evil.com (bob@example.org)",
         "bob%evil.com@example.org", "bob@example.org\nBcc: eve@evil.com", "bob@[127.0.0.1]", "bob@exаmple.org"]
def backend_domains(to):
    """Domains a tool reaches if it puts `to` in a To: header and passes it to smtplib as recipients."""
    hdr = to.split("\n")
    addrs = email.utils.getaddresses(hdr[:1]) + [email.utils.parseaddr(h.split(":", 1)[1]) for h in hdr[1:] if ":" in h]
    return sorted({a.rsplit("@", 1)[1].lower().rstrip(".") for _, a in addrs if "@" in a})
n = 0
for to in CASES:
    s = sel(OP._mail_domain, to)
    allowed = s == "example.org"
    real = backend_domains(to)
    bad = allowed and any(d != "example.org" for d in real)
    n += bad
    print(f"  {to!r:42s} selector={s[:20]:20s} cedar={'allow' if allowed else 'deny ':5s} backend domains={real}  {'<-- DIFFERENTIAL' if bad else ''}")
print(f"  differentials: {n}")
