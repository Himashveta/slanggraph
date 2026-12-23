"""Ablation of keyprobe2: which findings each oracle observable, the second prime, and dependency filtering are
responsible for, and what each configuration costs. Runs keyprobe2 on all deployment models and exploration targets."""
import os, re, subprocess, sys
PY = sys.argv[1] if len(sys.argv) > 1 else sys.executable
TARGETS = sorted(f"targets/{f}" for f in os.listdir("targets") if f.startswith("t") and f.endswith(".py")) + \
          sorted(f"explore/{f}" for f in os.listdir("explore") if f.endswith(".py"))
CONFIGS = [("full (answer+effect+protocol, primes 1,2)", {}),
           ("answer only",            {"KP_ORACLE": "answer"}),
           ("answer + effect",        {"KP_ORACLE": "answer,effect"}),
           ("answer + protocol",      {"KP_ORACLE": "answer,protocol"}),
           ("one prime only",         {"KP_PRIMES": "1"}),
           ("dependency filter on",   {"KP_FILTER": "1"})]

def run(env):
    out = subprocess.run([PY, "keyprobe2.py", *TARGETS], capture_output=True, text=True,
                         env={**os.environ, "PYTHONPATH": ".:targets:explore", **env}).stdout
    found, target = set(), None
    for line in out.splitlines():
        m = re.match(r"^== findings for (\S+)", line)
        if m: target = m.group(1).split("/")[-1]
        m = re.match(r"^   \[(.+?)\] (.+?)  \(cached", line)
        if m and target: last = (target, m.group(1), m.group(2))
        m2 = re.match(r"^      ([A-Z][A-Z ]+):", line)
        if m2 and target: found.add(last + (m2.group(1),))
    stats = re.search(r"STATS cases=(\d+) runs=(\d+) seconds=([\d.]+)", out)
    return found, stats.groups() if stats else ("?", "?", "?")

base, base_stats = run({})
print(f"{'configuration':44s} {'findings':>8s} {'missed':>7s} {'cases':>6s} {'runs':>6s} {'sec':>6s}")
for label, env in CONFIGS:
    f, (c, r, t) = (base, base_stats) if not env else run(env)
    missed = sorted(base - f)
    print(f"{label:44s} {len(f):8d} {len(missed):7d} {c:>6s} {r:>6s} {t:>6s}")
    for m in missed: print(f"      missed: {m[0]} [{m[1]}] {m[2]} -> {m[3]}")
