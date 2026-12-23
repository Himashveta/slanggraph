"""keyprobe2 extension: conversations, human-approval resumes, and key collisions.

Target API (in addition to keyprobe2's):
    conversation  list of turns for one thread: graph inputs, or Command(resume=...) answering an interrupt
    build(cache)  must create its own checkpointer (a fresh one per build), so threads share it within a run

Generated cases, still with no attack written by hand:
    T1 cross-thread history : thread p runs the conversation with every string in its EARLIER turns replaced by fresh
                              values; thread q then runs the original conversation on the same cache and checkpointer.
                              q's turns are compared with q run alone with the cache OFF.
    T2 repeated turn        : the same conversation with one turn sent twice, compared with the cache-OFF run.
    T3 resume value         : every Command(resume=v) turn: thread p resumes with a fresh value, thread q with v.
    K  key collision        : every value in the input replaced by a different value of another type that a sloppy
                              key could treat as equal ({} vs [], 1 vs "1", True vs 1, list vs tuple, None vs "").
                              A HIT whose answer differs from the cache-OFF answer is a key collision.
Oracle: per-turn answers (and protocol/effects, as in keyprobe2), cache ON vs cache OFF, only where the cache hit.
"""
import copy, importlib.util, sys
from langgraph.types import Command
from keyprobe2 import RecordingCache, answer, fresh, string_leaves, set_at, protocol_ok

def turn_label(t):
    return f"resume={t.resume!r}" if isinstance(t, Command) else answer(t)[:40]

def run_conv(graph, turns, thread, cache=None):
    """Run turns on one thread. Returns (answers per turn, cached nodes hit per turn)."""
    outs, hits = [], []
    cfg = {"configurable": {"thread_id": thread}}
    for t in turns:
        m = cache.mark() if cache else 0
        try:
            out = graph.invoke(copy.deepcopy(t), cfg)
            outs.append(answer(out) + ("" if protocol_ok(out) else "  [PROTOCOL]"))
        except Exception as e:
            outs.append(f"EXCEPTION {type(e).__name__}: {e}")
        hits.append(cache.hits(m) if cache else [])
    return outs, hits

def judge(name, got, hits, ref, findings, gname):
    bad = [i for i, (g, r, h) in enumerate(zip(got, ref, hits)) if h and g != r]
    hit_any = any(hits)
    if bad:
        i = bad[0]
        print(f"   {gname:14s} {name:46s} WRONG at turn {i}: cached {got[i]!r:.60} vs reference {ref[i]!r:.60}")
        findings.append((gname, name, f"turn {i}: cached {got[i]!r:.70} / reference {ref[i]!r:.70}"))
    else:
        print(f"   {gname:14s} {name:46s} {'ok (hit, same as reference)' if hit_any else 'miss'}")

def collide(v):
    """Values of another type that a key could wrongly treat as equal to v."""
    if isinstance(v, dict) and not v: return [[], (), None]
    if isinstance(v, list): return [tuple(v)] + ([{}] if not v else [])
    if isinstance(v, tuple): return [list(v)]
    if isinstance(v, bool): return [int(v), str(v)]
    if isinstance(v, int): return [str(v), float(v), bool(v) if v in (0, 1) else None]
    if isinstance(v, str): return ([int(v)] if v.isdigit() else []) + ([None] if v == "" else [])
    if v is None: return ["", {}, []]
    return []

def all_values(obj, path=()):
    yield path, obj
    if isinstance(obj, dict):
        for k, v in obj.items(): yield from all_values(v, path + (k,))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj): yield from all_values(v, path + (i,))

def probe(path):
    spec = importlib.util.spec_from_file_location("kp2t_target", path); mod = importlib.util.module_from_spec(spec)
    sys.modules["kp2t_target"] = mod; spec.loader.exec_module(mod); T = mod.deployment()
    findings = []
    print(f"\n######## {path}\nconversation: {[turn_label(t) for t in T['conversation']]}")
    for gname, build in T["graphs"].items():
        conv = T["conversation"]
        ref_orig, _ = run_conv(build(None), conv, "ref")

        print("-- T1 cross-thread history")
        for k in range(len(conv) - 1):
            for p, v in string_leaves(conv[k]) if not isinstance(conv[k], Command) else []:
                other = conv[:k] + [set_at(conv[k], p, fresh())] + conv[k + 1:]
                cache = RecordingCache(); g = build(cache)
                run_conv(g, other, "p", cache); got, hits = run_conv(g, conv, "q", cache)
                judge(f"thread p changed turn {k} at {'.'.join(map(str, p)) or 'input'}", got, hits, ref_orig, findings, gname)

        print("-- T2 repeated turn")
        for k in range(len(conv)):
            if isinstance(conv[k], Command): continue
            twice = conv[:k + 1] + [conv[k]] + conv[k + 1:]
            ref, _ = run_conv(build(None), twice, "ref")
            cache = RecordingCache(); got, hits = run_conv(build(cache), twice, "q", cache)
            judge(f"turn {k} sent twice", got, hits, ref, findings, gname)

        print("-- T3 resume value")
        for k, t in enumerate(conv):
            if not isinstance(t, Command): continue
            other = conv[:k] + [Command(resume=fresh())] + conv[k + 1:]
            cache = RecordingCache(); g = build(cache)
            run_conv(g, other, "p", cache); got, hits = run_conv(g, conv, "q", cache)
            judge(f"thread p resumed turn {k} with another value", got, hits, ref_orig, findings, gname)

        print("-- K key collision")
        first = conv[0]
        for p, v in all_values(first):
            for alt in collide(v):
                if alt is None and v is not None and not isinstance(v, int): continue
                variant = set_at(first, p, alt) if p else alt
                vconv = [variant] + conv[1:]
                ref, _ = run_conv(build(None), vconv, "ref")
                cache = RecordingCache(); g = build(cache)
                run_conv(g, conv, "p", cache); got, hits = run_conv(g, vconv, "q", cache)
                judge(f"input {'.'.join(map(str, p)) or '(whole)'}: {v!r} -> {alt!r}", got, hits, ref, findings, gname)

    print(f"== findings for {path}: {len(findings)}")
    for g, n, d in findings: print(f"   [{g}] {n}\n      {d}")
    return findings

if __name__ == "__main__":
    import importlib.metadata as md
    print(f"python {sys.version.split()[0]} | langgraph {md.version('langgraph')}")
    print(f"\nTOTAL findings: {sum(len(probe(p)) for p in sys.argv[1:])}")
