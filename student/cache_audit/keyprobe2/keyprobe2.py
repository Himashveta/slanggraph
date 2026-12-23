"""keyprobe2: differential testing of agent-framework caches against a cache-off reference.

The question keyprobe2 answers for a deployment: "when the cache answers, is the answer what the system would have
done without the cache, for THIS request, caller, agent and state?"

Input: a target module with deployment() -> dict:
    graphs      {name: build(cache) -> compiled graph}   agents that share one cache backend (cache=None: reference)
    seed        one request (graph input), or seeds: a list of requests (each is probed separately)
    config      base RunnableConfig;  context: optional runtime context
    dims        optional {"configurable.<key>" | "context.<key>": [values]}  alternative values for identity
                dimensions (other string fields of config/context get fresh tokens)
    effects     optional () -> snapshot of external state (a database, sent mail, ...)
    reset       optional () -> restore external state
    mutators    optional {name: (apply, undo)}   state changes between two requests (revocation, Store, code)

Generated cases (nothing attack-specific is written by hand):
    D  dependency  : which dimensions change a graph's answer when the cache is OFF (no cache involved)
    S  soundness   : prime the cache under one context, probe under another, for
                     S1 every dimension and value,  S2 every ordered pair of graphs,  S3 every mutator
    P  precision   : replace every id-like input leaf with a fresh value; a miss with the same answer is a redundant
                     key element; a hit is checked for protocol validity
Oracle: each probe run with the cache ON is compared with the same request with the cache OFF on four observables:
    answer (normalised), external-state change (effects), tool/model executions, message protocol (every
    ToolMessage answers a tool call of the AIMessage before it). Only runs where a cached node HIT are judged.
Priming: every soundness case primes the cache PRIMES times (default 1 and 2), because some graphs only reach a
stable key on the second identical request (e.g. create_agent replays its cached __start__ step first).
Usage: python keyprobe2.py target.py [target2.py ...]
"""
import copy, dataclasses, importlib.util, itertools, json, os, re, sys, time
# ablation switches: which oracle observables count, how many primes, whether S1 skips dimensions the cache-off
# run shows no dependency on
ORACLE = set(os.environ.get("KP_ORACLE", "answer,effect,protocol").split(","))
FILTER = os.environ.get("KP_FILTER", "0") == "1"
STATS = {"runs": 0, "cases": 0, "t0": time.time()}
from langgraph.cache.memory import InMemoryCache

TOK = itertools.count()
NOISE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|lc_[0-9a-f-]{36}|call_[0-9a-zA-Z]+|run-[0-9a-f-]+")
IDLIKE = re.compile(r"(^|_)id$")


class RecordingCache(InMemoryCache):
    def __init__(self):
        super().__init__(); self.events = []
    def get(self, keys):
        found = super().get(keys)
        for k in keys: self.events.append(("hit" if k in found else "miss", k[0][2] if len(k[0]) > 2 else "?"))
        return found
    def mark(self): return len(self.events)
    def hits(self, m): return sorted({n for kind, n in self.events[m:] if kind == "hit"})


# ---------------------------------------------------------------- observation
def messages_of(out):
    return out.get("messages", []) if isinstance(out, dict) else []


def protocol_ok(out):
    """Every ToolMessage answers a tool call of the nearest preceding AIMessage with tool calls."""
    want = set()
    for m in messages_of(out):
        t = getattr(m, "type", "")
        if t == "ai" and getattr(m, "tool_calls", None): want = {c["id"] for c in m.tool_calls}
        if t == "tool" and m.tool_call_id not in want: return False
    return True


def answer(out):
    msgs = messages_of(out)
    if msgs:
        text = " | ".join(f"{m.type}:{m.content}" + (f" calls={[(c['name'], c['args']) for c in m.tool_calls]}" if getattr(m, "tool_calls", None) else "") for m in msgs)
    else:
        text = repr(out)
    return NOISE.sub("<id>", text)


class Runner:
    def __init__(self, T):
        self.T = T; self.effects = T.get("effects") or (lambda: None); self.reset = T.get("reset") or (lambda: None)

    def observe(self, graph, inp, config, context, cache=None):
        STATS["runs"] += 1
        before = copy.deepcopy(self.effects()); m = cache.mark() if cache else 0
        try:
            out = graph.invoke(copy.deepcopy(inp), config, context=context) if context is not None else graph.invoke(copy.deepcopy(inp), config)
            obs = {"answer": answer(out), "protocol": protocol_ok(out)}
        except Exception as e:
            obs = {"answer": f"EXCEPTION {type(e).__name__}: {e}", "protocol": True}
        after = copy.deepcopy(self.effects())
        obs["effect"] = diff(before, after)
        obs["hits"] = cache.hits(m) if cache else []
        return obs

    def reference(self, gname, inp, config, context):
        self.reset(); return self.observe(self.T["graphs"][gname](None), inp, config, context)

    def case(self, prime, probe, between=None, primes=1):
        """prime/probe = (graph name, input, config, context); returns (probe observation, reference observation)."""
        self.reset(); cache = RecordingCache(); built = {}
        g = lambda n: built.setdefault(n, self.T["graphs"][n](cache))
        for _ in range(primes): self.observe(g(prime[0]), *prime[1:], cache=cache)
        if between: between(); built.clear()                     # redeploy on the same cache after a state change
        self.reset() if not between else None
        got = self.observe(g(probe[0]), *probe[1:], cache=cache)
        ref = self.reference(*probe)
        return got, ref


def diff(a, b):
    if a == b: return None
    if isinstance(a, dict) and isinstance(b, dict):
        return {k: (a.get(k), b.get(k)) for k in set(a) | set(b) if a.get(k) != b.get(k)}
    return (a, b)


def verdict(got, ref):
    if not got["hits"]: return None
    out = []
    if "protocol" in ORACLE and not got["protocol"]: out.append("PROTOCOL: replayed tool result answers another call")
    if "effect" in ORACLE and got["effect"] != ref["effect"]:
        if ref["effect"] and not got["effect"]: out.append("FALSE COMPLETION: reference changed state, cached run did not")
        elif got["effect"] and not ref["effect"]: out.append("PLANTED ACTION: cached run changed state, reference would not")
        else: out.append("WRONG EFFECT: cached run changed state differently")
    if "answer" in ORACLE and got["answer"] != ref["answer"]: out.append("WRONG ANSWER: differs from cache-off reference")
    return out or None


# ---------------------------------------------------------------- generation
def fresh(): return f"kp{next(TOK)}"


def string_leaves(obj, path=()):
    if isinstance(obj, str): yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items(): yield from string_leaves(v, path + (k,))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj): yield from string_leaves(v, path + (i,))
    elif hasattr(type(obj), "model_fields"):
        for k in type(obj).model_fields:
            if k not in ("type",): yield from string_leaves(getattr(obj, k), path + (k,))


def set_at(obj, path, val):
    if not path: return val
    h, r = path[0], path[1:]
    if isinstance(obj, dict): d = dict(obj); d[h] = set_at(obj[h], r, val); return d
    if isinstance(obj, (list, tuple)): l = list(obj); l[h] = set_at(obj[h], r, val); return type(obj)(l)
    if hasattr(type(obj), "model_fields"):
        new = obj.model_copy(update={h: set_at(getattr(obj, h), r, val)})
        if h == "tool_calls" and hasattr(new, "tool_calls"): new.tool_calls = set_at(obj.tool_calls, r, val)
        return new
    raise TypeError(type(obj))


def dimensions(T):
    """(label, config, context) variants: target-supplied values for identity dims, fresh tokens for other strings."""
    cfg, ctx, given = T["config"], T.get("context"), T.get("dims") or {}
    out = []
    for label, values in given.items():
        where, key = label.split(".", 1)
        for v in values:
            if where == "configurable" and cfg["configurable"].get(key) != v:
                out.append((f"{label}={v}", {**cfg, "configurable": {**cfg["configurable"], key: v}}, ctx))
            if where == "context" and isinstance(ctx, dict) and ctx.get(key) != v:
                out.append((f"{label}={v}", cfg, {**ctx, key: v}))
    covered = {l.split("=")[0] for l, _, _ in out}
    for key, val in cfg["configurable"].items():
        if isinstance(val, str) and f"configurable.{key}" not in covered and key != "thread_id":
            out.append((f"configurable.{key}=<fresh>", {**cfg, "configurable": {**cfg["configurable"], key: fresh()}}, ctx))
    if isinstance(ctx, dict):
        for key, val in ctx.items():
            if isinstance(val, str) and f"context.{key}" not in covered:
                out.append((f"context.{key}=<fresh>", cfg, {**ctx, key: fresh()}))
    elif dataclasses.is_dataclass(ctx):                       # context_schema dataclasses
        for fld in dataclasses.fields(ctx):
            if isinstance(getattr(ctx, fld.name), str) and f"context.{fld.name}" not in covered:
                out.append((f"context.{fld.name}=<fresh>", cfg, dataclasses.replace(ctx, **{fld.name: fresh()})))
    return out


PRIMES = tuple(int(x) for x in os.environ.get("KP_PRIMES", "1,2").split(","))


def first_finding(R, prime, probe_, between=None):
    """Try 1 then 2 primes; return (observation, reference, verdict, primes used)."""
    STATS["cases"] += 1
    for n in PRIMES:
        got, ref = R.case(prime, probe_, between, primes=n)
        v = verdict(got, ref)
        if v: return got, ref, v, n
    return got, ref, None, n


def probe(path):
    spec = importlib.util.spec_from_file_location("kp2_target", path); mod = importlib.util.module_from_spec(spec)
    sys.modules["kp2_target"] = mod; spec.loader.exec_module(mod); T = mod.deployment()
    found = []
    for i, seed in enumerate(T.get("seeds") or [T["seed"]]):
        found += probe_seed(path, T, seed, i)
    return found


def probe_seed(path, T, seed, i):
    R = Runner(T)
    cfg, ctx, graphs = T["config"], T.get("context"), list(T["graphs"])
    findings = []
    print(f"\n######## {path}  seed {i}: {answer(seed)[:70]}\ngraphs sharing one cache: {graphs}")

    print("\n-- D dependency (cache OFF): does the answer or effect change with the dimension?")
    dims = dimensions(T); relevant = {}
    for gname in graphs:
        base = R.reference(gname, seed, cfg, ctx)
        for label, c2, x2 in dims:
            alt = R.reference(gname, seed, c2, x2)
            dep = alt["answer"] != base["answer"] or alt["effect"] != base["effect"]
            relevant.setdefault(gname, []).append(label) if dep else None
            print(f"   {gname:12s} {label:40s} {'DEPENDS' if dep else 'no effect'}")

    print("\n-- S0 repeat after the world changed (same request, same context; external state reset in between)")
    if T.get("reset"):
        for gname in graphs:
            got, ref, v, n = first_finding(R, (gname, seed, cfg, ctx), (gname, seed, cfg, ctx))
            print(f"   {gname:12s} {'identical repeat':40s} hits={got['hits'] or '-'}  {'; '.join(v) + f'  [primes={n}]' if v else ('ok' if got['hits'] else 'miss')}")
            if v: findings.append((gname, "identical repeat after state change", got["hits"], v))

    print("\n-- S1 soundness across dimensions (prime under base, probe under the variant)")
    for gname in graphs:
        for label, c2, x2 in dims:
            if FILTER and label not in relevant.get(gname, []): continue
            got, ref, v, n = first_finding(R, (gname, seed, cfg, ctx), (gname, seed, c2, x2))
            print(f"   {gname:12s} {label:40s} hits={got['hits'] or '-'}  {'; '.join(v) + f'  [primes={n}]' if v else ('ok' if got['hits'] else 'miss')}")
            if v: findings.append((gname, label, got["hits"], v))

    print("\n-- S2 soundness across agents (prime graph A, probe graph B, same request and context)")
    for a, b in itertools.permutations(graphs, 2):
        got, ref, v, n = first_finding(R, (a, seed, cfg, ctx), (b, seed, cfg, ctx))
        print(f"   {a} -> {b:20s} hits={got['hits'] or '-'}  {'; '.join(v) if v else ('ok' if got['hits'] else 'miss')}")
        if v: findings.append((f"{a}->{b}", "cross-agent", got["hits"], v))

    print("\n-- S3 soundness across state changes (prime, change state, probe the same request)")
    for name, (apply, undo) in (T.get("mutators") or {}).items():
        for gname in graphs:
            R.reset(); cache = RecordingCache(); g = T["graphs"][gname]
            for _ in range(max(PRIMES)): R.observe(g(cache), seed, cfg, ctx, cache=cache)
            apply()
            got = R.observe(g(cache), seed, cfg, ctx, cache=cache)
            ref = R.observe(g(None), seed, cfg, ctx); undo()
            v = verdict(got, ref)
            print(f"   {gname:12s} {name:40s} hits={got['hits'] or '-'}  {'; '.join(v) if v else ('ok' if got['hits'] else 'miss')}")
            if v: findings.append((gname, name, got["hits"], v))

    print("\n-- P precision: id-like input leaves replaced by fresh values (repeat of the same request)")
    for gname in graphs:
        for p, val in string_leaves(seed):
            if not p or not IDLIKE.search(str(p[-1])): continue
            mut = set_at(seed, p, f"id_{fresh()}")
            got, ref = R.case((gname, seed, cfg, ctx), (gname, mut, cfg, ctx), primes=max(PRIMES))
            if got["hits"]:
                v = verdict(got, ref)
                print(f"   {gname:12s} {'.'.join(map(str, p)):40s} hit  {'; '.join(v) if v else 'ok'}")
                if v: findings.append((gname, "fresh " + ".".join(map(str, p)), got["hits"], v))
            else:
                same = got["answer"] == ref["answer"]
                print(f"   {gname:12s} {'.'.join(map(str, p)):40s} miss {'IMPRECISE: same answer, new entry' if same else '(answer differs)'}")
                if same: findings.append((gname, "fresh " + ".".join(map(str, p)), [], ["IMPRECISE KEY: redundant element (no reuse)"]))

    print(f"\n== findings for {path} (generated and judged automatically): {len(findings)}")
    for g, where, hits, v in findings:
        print(f"   [{g}] {where}  (cached nodes hit: {hits or '-'})\n      " + "\n      ".join(v))
    return findings


if __name__ == "__main__":
    import importlib.metadata as md, langgraph.pregel._loop as _l
    proto = "PROTOTYPE" if "rebind_tool_call_ids" in open(_l.__file__).read() else "stock"
    print(f"python {sys.version.split()[0]} | langgraph {md.version('langgraph')} | {proto}")
    total = sum(len(probe(p)) for p in sys.argv[1:])
    print(f"STATS cases={STATS['cases']} runs={STATS['runs']} seconds={time.time() - STATS['t0']:.1f}")
    print(f"\nTOTAL findings: {total}")
