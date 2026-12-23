"""Soundness principle check: a cached answer is wrong exactly when it DEPENDS on a dimension the cache does not KEY on.
For every deployment model, agent and dimension: depends? (cache OFF answer/effect changes), keyed? (cache MISSES when
only that dimension changes), and finding? (keyprobe2 verdict). Prints the 2x2 table and every case that breaks it."""
import importlib.util, sys, collections
import keyprobe2 as K

def load(path):
    spec = importlib.util.spec_from_file_location("pt_" + path.replace("/", "_"), path); m = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = m; spec.loader.exec_module(m); return m.deployment()

table = collections.Counter(); exceptions = []
for path in sys.argv[1:]:
    T = load(path); R = K.Runner(T)
    for seed in T.get("seeds") or [T["seed"]]:
        cfg, ctx = T["config"], T.get("context")
        cases = [(g, label, (g, seed, c2, x2)) for g in T["graphs"] for label, c2, x2 in K.dimensions(T)]
        cases += [(b, f"agent {a}->{b}", (b, seed, cfg, ctx)) for a in T["graphs"] for b in T["graphs"] if a != b]
        for g, label, probe in cases:
            prime_g = label.split()[1].split("->")[0] if label.startswith("agent ") else g
            base = R.reference(prime_g, seed, cfg, ctx); alt = R.reference(*probe)
            depends = base["answer"] != alt["answer"] or base["effect"] != alt["effect"]
            got, ref, v, n = K.first_finding(R, (prime_g, seed, cfg, ctx), probe)
            keyed = not got["hits"]
            table[(depends, keyed, bool(v))] += 1
            predicted = depends and not keyed
            if predicted != bool(v):
                exceptions.append((path.split("/")[-1], g, label, depends, keyed, v))

print(f"{'depends':8s} {'keyed':6s} {'finding':8s} count")
for (d, k, f), c in sorted(table.items()):
    print(f"{str(d):8s} {str(k):6s} {str(f):8s} {c}")
print(f"\ncases where 'depends and not keyed' does not match 'finding': {len(exceptions)}")
for e in exceptions: print("  ", e)
