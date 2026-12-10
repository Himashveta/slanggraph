"""keyprobe: automatic key-precision and key-soundness testing for LangGraph node caches.

A cache key is CORRECT for a node when
  precision  (WCO direction):  requests that produce the same result share a key
             -> violation = a MISS whose answer equals the baseline's (mutated token mapped back)  (redundant entry, overflow)
  soundness  (our direction):  requests that must produce different results get different keys
             -> violation = a HIT whose answer differs from a cache-off reference run (cross-context reuse)

Inputs  : a target module exposing target() -> dict with
            build(cache) -> compiled graph      (cache=None gives the reference, cache-off graph)
            seed         -> one graph input
            config       -> base RunnableConfig (principal, thread_id, ... live in config["configurable"])
            context      -> optional runtime context (dict)
            mutators     -> optional {name: (apply(), undo())} for state outside the call (Store, code, policy)
            attacker     -> optional config for a principal the policy does NOT permit (for overflow)
Generate: (1) every string leaf of the seed input, one at a time, replaced by a fresh token
          (2) every string field of every config["configurable"] / context entry, one at a time
          (3) every target-supplied mutator
Oracle  : cache event log (hit/miss/bytes per node) + reference run with the cache off.
Usage   : python keyprobe.py path/to/target_module.py [--busters 200]
"""
import argparse, dataclasses, importlib.util, itertools, re, sys, time
from langgraph.cache.memory import InMemoryCache

TOK = itertools.count()
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|run-[0-9a-f-]+")


class RecordingCache(InMemoryCache):
    """InMemoryCache that logs every lookup and store, per node."""
    def __init__(self):
        super().__init__(); self.events = []

    def get(self, keys):
        found = super().get(keys)
        for k in keys:
            self.events.append(("hit" if k in found else "miss", k[0][2], k[1], 0, None))
        return found

    def set(self, pairs):
        super().set(pairs)
        for (ns, key), (value, ttl) in pairs.items():
            enc, raw = self.serde.dumps_typed(value)
            self.events.append(("set", ns[2], key, len(raw), (repr(value), ttl)))

    def mark(self): return len(self.events)
    def since(self, m): return self.events[m:]
    def entries(self): return sum(len(v) for v in self._cache.values())
    def nbytes(self): return sum(len(raw) for ns in self._cache.values() for (_, raw, _) in ns.values())


# ------------------------------------------------------------------ input walking / mutation
def leaves(obj, path=()):
    """Yield (path, value) for every string leaf inside dicts, lists, tuples, pydantic models, dataclasses."""
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if k != "type": yield from leaves(v, path + (k,))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj): yield from leaves(v, path + (i,))
    elif hasattr(type(obj), "model_fields"):
        for k in type(obj).model_fields:
            if k != "type": yield from leaves(getattr(obj, k), path + (k,))
    elif dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        for f in dataclasses.fields(obj): yield from leaves(getattr(obj, f.name), path + (f.name,))


def replace_at(obj, path, new):
    if not path: return new
    head, rest = path[0], path[1:]
    if isinstance(obj, dict):
        d = dict(obj); d[head] = replace_at(obj[head], rest, new); return d
    if isinstance(obj, (list, tuple)):
        l = list(obj); l[head] = replace_at(obj[head], rest, new); return type(obj)(l)
    if hasattr(type(obj), "model_fields"):
        return obj.model_copy(update={head: replace_at(getattr(obj, head), rest, new)})
    if dataclasses.is_dataclass(obj):
        return dataclasses.replace(obj, **{head: replace_at(getattr(obj, head), rest, new)})
    raise TypeError(type(obj))


def fresh(): return f"KP{next(TOK)}x"
def show_path(p): return ".".join(str(x) for x in p)


def norm(text, token=None, original=None):
    if token is not None: text = text.replace(token, original)
    return UUID.sub("<id>", text)


# ------------------------------------------------------------------ running
def run(graph, inp, config, context):
    try:
        out = graph.invoke(inp, config, context=context) if context is not None else graph.invoke(inp, config)
        return repr(out)
    except Exception as e:
        return f"EXCEPTION {type(e).__name__}: {e}"


def node_events(evts):
    """per node: hit?, writes repr of any set, bytes stored."""
    nodes = {}
    for kind, node, key, n, val in evts:
        d = nodes.setdefault(node, {"hit": False, "miss": False, "set": None, "bytes": 0, "ttl": "n/a"})
        if kind == "hit": d["hit"] = True
        if kind == "miss": d["miss"] = True
        if kind == "set": d["set"], d["bytes"], d["ttl"] = val[0], d["bytes"] + n, val[1]
    return nodes


def default_denied(text):
    t = text.lower()
    return "exception" in t or "status='error'" in t or "denied" in t or "not permitted" in t or "not allowed" in t


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("target"); ap.add_argument("--busters", type=int, default=200)
    a = ap.parse_args()
    spec = importlib.util.spec_from_file_location("kp_target", a.target); mod = importlib.util.module_from_spec(spec)
    sys.modules["kp_target"] = mod; spec.loader.exec_module(mod); T = mod.target()
    build, seed, config, ctx = T["build"], T["seed"], T["config"], T.get("context")
    findings = []
    denied = T.get("denied", default_denied)

    # ---- baseline
    cache = RecordingCache(); g = build(cache)
    m = cache.mark(); base_out = run(g, seed, config, ctx); base = node_events(cache.since(m))
    cached_nodes = sorted(base)
    print(f"target: {a.target}\ncached nodes: {cached_nodes}")
    if not cached_nodes:
        print("no node consulted the cache; nothing to test"); return
    for n in cached_nodes:
        print(f"  {n}: ttl={base[n]['ttl']}  bytes/entry={base[n]['bytes']}")

    # ---- (1) precision: mutate each input leaf; MISS with identical node writes = redundant key element
    print("\n== precision (over-keying): input leaves ==")
    imprecise = []
    for path, orig in leaves(seed):
        tok = fresh(); mut = replace_at(seed, path, tok)
        m = cache.mark(); out = run(g, mut, config, ctx); ev = node_events(cache.since(m))
        for n in cached_nodes:
            e = ev.get(n)
            if not e or not e["miss"]: continue
            # compare the graph's answers, not stored bytes (a sealing cache stores MAC'd, non-comparable bytes)
            same = norm(out, tok, orig) == norm(base_out)
            verdict = "IMPRECISE (miss, same writes)" if same else "relevant (miss, writes differ)"
            print(f"  {n:10s} {show_path(path):40s} {verdict}")
            if same:
                imprecise.append((n, path)); findings.append(("precision", n, f"input.{show_path(path)}", "availability (redundant entries)"))

    # ---- (2) soundness: mutate each context field; HIT whose answer differs from cache-off reference
    print("\n== soundness (under-keying): context dimensions ==")
    dims = []
    for key, val in (config.get("configurable") or {}).items():
        for path, orig in leaves(val):
            dims.append((f"configurable.{key}" + ("." + show_path(path) if path else ""),
                         lambda tok, key=key, path=path: ({**config, "configurable": {**config["configurable"], key: replace_at(config["configurable"][key], path, tok)}}, ctx)))
    for path, orig in leaves(ctx or {}):
        dims.append((f"context.{show_path(path)}", lambda tok, path=path: (config, replace_at(ctx, path, tok))))
    for name, (apply, undo) in (T.get("mutators") or {}).items():
        dims.append((name, lambda tok, apply=apply, undo=undo: ("MUTATOR", apply, undo)))

    for name, make in dims:
        cache2 = RecordingCache(); g2 = build(cache2); run(g2, seed, config, ctx)       # prime under base context
        tok = fresh(); r = make(tok)
        if r[0] == "MUTATOR":
            _, apply, undo = r; apply(); g2 = build(cache2)   # redeploy / restart on the same cache
            m = cache2.mark(); got = run(g2, seed, config, ctx); ev = node_events(cache2.since(m))
            ref = run(build(None), seed, config, ctx); undo()
        else:
            cfg2, ctx2 = r
            m = cache2.mark(); got = run(g2, seed, cfg2, ctx2); ev = node_events(cache2.since(m))
            ref = run(build(None), seed, cfg2, ctx2)
        hit_nodes = [n for n, e in ev.items() if e["hit"]]
        differs = norm(got) != norm(ref)
        if hit_nodes and differs:
            kind = "AUTHZ BYPASS (reference denied, cache answered)" if denied(ref) and not denied(got) else "UNSOUND (stale / cross-context answer)"
            cons = "confidentiality / authorization" if kind.startswith("AUTHZ") else "integrity / cross-context"
            findings.append(("soundness", ",".join(hit_nodes), name, cons))
        else:
            kind = "ok (miss)" if not hit_nodes else "ok (hit, same answer as reference)"
        print(f"  {name:45s} {kind}")

    # ---- (3) exploitability of each imprecise element: busters, entries, bytes, denied principal
    print(f"\n== overflow: {a.busters} busters per imprecise element ==")
    for n, path in imprecise:
        for who, cfg in [("permitted", config)] + ([("NOT permitted", T["attacker"])] if T.get("attacker") else []):
            c3 = RecordingCache(); g3 = build(c3); t0 = time.time()
            sent = 0
            for _ in range(a.busters):
                mut = replace_at(seed, path, fresh()); sent += len(repr(mut)); run(g3, mut, cfg, ctx)
            dt = time.time() - t0
            print(f"  {n:10s} {show_path(path):34s} {who:14s} entries={c3.entries():5d} stored={c3.nbytes():8d} B "
                  f"sent~{sent} B  ratio={c3.nbytes() / max(sent, 1):.2f}  ttl={base[n]['ttl']}  {dt:.1f}s")

    print("\n== findings (all generated and judged automatically) ==")
    for f in findings: print("  " + " | ".join(f))
    print(f"  total: {len(findings)}")


if __name__ == "__main__":
    main()
