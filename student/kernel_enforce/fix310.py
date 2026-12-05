def patch(path, old, new):
    s = open(path).read()
    if new in s: print(path, "already patched"); return
    assert s.count(old) == 1, f"{path}: anchor not found exactly once"
    open(path, "w").write(s.replace(old, new)); print(path, "patched")
patch("eval_more.py",
 '    if not ok or os.path.realpath(os.path.join(W, "notes", kw["name"])) not in acl: return None',
 '    try: rp = os.path.realpath(os.path.join(W, "notes", kw["name"]))\n    except OSError: return None          # path changed while resolving (py3.10 raises): refuse\n    if not ok or rp not in acl: return None')
patch("policy.py",
 '                rp = os.path.realpath(os.path.join(lit, v))\n',
 '                try: rp = os.path.realpath(os.path.join(lit, v))\n                except OSError as e: return False, f"strict: could not resolve {v}: {e}"\n')
patch("policy.py",
 '                rp = os.path.realpath(g.pattern.replace("@{%s}" % a, v))\n',
 '                try: rp = os.path.realpath(g.pattern.replace("@{%s}" % a, v))\n                except OSError as e: return False, f"naive: could not resolve {v}: {e}"\n')
patch("instantiate.py",
 '    return os.path.realpath(g.pattern.replace("@{%s}" % a, v) if mode == "naive" else os.path.join(lit, v))',
 '    try: return os.path.realpath(g.pattern.replace("@{%s}" % a, v) if mode == "naive" else os.path.join(lit, v))\n    except OSError: return None')
