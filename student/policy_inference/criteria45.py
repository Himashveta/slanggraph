"""Success criteria 4 and 5, as one table.
  4. Normalization prevents alternate spellings from bypassing policy:
     every spelling of the SAME object must normalize to ONE selector.
  5. Unknown, malformed and adversarial inputs fail closed with useful errors:
     every bad input must be rejected by the trusted normalizer, with a message.
Uses the real normalizers: slangGraph's built-ins and the engine's generated ones.
Run from libs/prebuilt:  uv run python ../../student/policy_inference/criteria45.py"""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from langgraph.prebuilt.security import object_policy as OP
from engine import normalizers as EN

d = os.path.realpath(tempfile.mkdtemp(prefix="crit_"))
os.makedirs(f"{d}/notes/sub"); open(f"{d}/notes/a.txt", "w").write("a"); os.symlink("a.txt", f"{d}/notes/link_to_a")
CLASSES = {
  "fs.realpath (built-in)": (OP._fs_realpath,
      [f"{d}/notes/a.txt", f"{d}/notes/./a.txt", f"{d}/notes/sub/../a.txt", f"{d}//notes//a.txt", f"{d}/notes/link_to_a"],
      ["", f"{d}/notes/missing.txt", "a\x00b", f"{d}/notes/a.txt\n"]),
  "fs.joined_realpath (engine)": (EN.joined_realpath,
      [f"{d}|notes|a.txt", f"{d}/notes|a.txt", f"{d}|notes|./a.txt", f"{d}|notes|sub/../a.txt", f"{d}|notes|link_to_a"],
      ["", "no-delimiter", f"{d}||a.txt", f"{d}|notes|missing.txt", f"{d}|notes|a\x00b"]),
  "fs.parent_realpath (engine)": (EN.parent_realpath,
      [f"{d}/notes/new.txt", f"{d}/notes/./new.txt", f"{d}/notes/sub/../new.txt"],
      ["", f"{d}/missing_dir/new.txt", f"{d}/notes/", f"{d}/notes/sub", f"{d}/notes/x\x00y"]),
  "net.origin (engine)": (EN.net_origin,
      ["http://example.org/", "HTTP://EXAMPLE.ORG:80/a", "http://example.org:80", "http://example.org/../x"],
      ["file:///etc/passwd", "ftp://example.org/", "", "http://", "javascript:alert(1)"]),
  "sql.table_ref (built-in)": (OP._sql_table_ref,
      ["reports", "REPORTS", "public.reports", "main.reports"],
      ["", "reports; DROP TABLE x", "a.b.c", "\"reports\"", "1table"]),
  "mail.domain (built-in)": (OP._mail_domain,
      ["bob@example.org", "BOB@EXAMPLE.ORG", "bob@Example.Org"],
      ["", "bob", "bob@example.org,eve@evil.com", "Bob <eve@evil.com>", "bob@example.org\nBcc: eve@evil.com"]),
}
def sel(fn, v):
    try: return True, fn(v).selector
    except Exception as e: return False, f"{type(e).__name__}: {e}"

print(f"{'class':30s} criterion 4: spellings of one object -> one selector?")
c4 = []
for name, (fn, same, bad) in CLASSES.items():
    got = [sel(fn, v) for v in same]
    selectors = {s for ok, s in got if ok}
    verdict = "PASS" if len(selectors) == 1 and all(ok for ok, _ in got) else "FAIL"
    c4.append(verdict)
    print(f"  {name:28s} {verdict}   distinct selectors: {sorted(x.replace(d, '$D') for x in selectors)}")
    for v, (ok, s) in zip(same, got):
        if not ok: print(f"      rejected a valid spelling {v.replace(d, '$D')!r}: {s.replace(d, '$D')[:80]}")
print(f"\n{'class':30s} criterion 5: malformed / adversarial input -> fail closed with a message?")
c5 = []
for name, (fn, same, bad) in CLASSES.items():
    for v in bad:
        ok, s = sel(fn, v)
        verdict = "FAIL (accepted)" if ok else "PASS"
        c5.append(verdict.startswith("PASS"))
        print(f"  {name:28s} {repr(v.replace(d, '$D'))[:34]:34s} {verdict:16s} {s.replace(d, '$D')[:70]}")
print(f"\ncriterion 4: {c4.count('PASS')}/{len(c4)} classes canonicalize every spelling;  criterion 5: {sum(c5)}/{len(c5)} bad inputs fail closed")
