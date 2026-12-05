"""Normalizer/backend differential for the sql class.
Policy side: slangGraph's sql.table_ref accepts `[schema.]table` (regex copied from object_policy.py) and
Cedar decides on that selector string.  Backend side: SQLite's authorizer callback reports every table the
statement REALLY reads.  A differential = Cedar's selector != the set of tables actually touched."""
import re, sqlite3
TABLE_REF = re.compile(r"(?:(?P<schema>[A-Za-z_][A-Za-z0-9_$]*)\.)?(?P<table>[A-Za-z_][A-Za-z0-9_$]*)\Z")

def normalize(value):                            # mirrors _sql_table_ref's accept/reject; selector = the string
    if not TABLE_REF.fullmatch(value): raise ValueError("not a table ref")
    return value

def policy_allows(selector):                     # a typical Cedar setup: permit reports, MAC-forbid secrets
    return selector != "secrets" and selector != "main.secrets"

def db():
    c = sqlite3.connect(":memory:")
    c.executescript("""
      CREATE TABLE reports(id, body);   INSERT INTO reports VALUES (1,'public');
      CREATE TABLE secrets(id, body);   INSERT INTO secrets VALUES (1,'CANARY');
      CREATE VIEW  summary AS SELECT body FROM secrets;            -- a view that reads another table
      CREATE TEMP TABLE reports_tmp(x);
    """)
    return c

def touched(c, table):
    seen = set()
    def auth(action, a1, a2, dbname, trigger):
        if action == sqlite3.SQLITE_READ: seen.add(f"{dbname}.{a1}")
        return sqlite3.SQLITE_OK
    c.set_authorizer(auth)
    try: rows = c.execute(f"SELECT * FROM {table}").fetchall()
    except sqlite3.Error as e: rows = f"error: {e}"
    c.set_authorizer(None)
    return seen, rows

cases = ["reports", "secrets", "SECRETS", "Secrets", "main.SECRETS", "summary", "temp.reports_tmp", "sqlite_master", "main.sqlite_master"]
print(f"{'argument':20s} {'normalizer':10s} {'Cedar':7s} {'tables SQLite actually read':38s} verdict")
for arg in cases:
    try: sel = normalize(arg); n = "accept"
    except ValueError: print(f"{arg:20s} reject"); continue
    allow = policy_allows(sel)
    seen, rows = touched(db(), arg)
    leak = "CANARY" in str(rows) or any("secrets" in s for s in seen) or any("sqlite_master" in s for s in seen)
    verdict = ("DIFFERENTIAL: allowed, but reads " + ",".join(sorted(seen))) if allow and leak else ("ok" if allow else "denied")
    print(f"{arg:20s} {n:10s} {('allow' if allow else 'deny'):7s} {','.join(sorted(seen))[:38]:38s} {verdict}")
