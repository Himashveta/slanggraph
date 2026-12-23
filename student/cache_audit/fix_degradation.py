"""Make availprobe F4 and avail_defense A4 report degradation the same way: same rounds, and the
first (warm-up) round separate from the steady state. Run from student/cache_audit."""
from pathlib import Path

def edit(path, old, new):
    p = Path(path); s = p.read_text()
    if new in s: print(f"  {path}: already updated"); return
    assert s.count(old) == 1, f"{path}: text to replace not found"
    p.write_text(s.replace(old, new)); print(f"  {path}: updated")

edit("availprobe.py",
'''        c = BoundedLRU(100); g = graph(c); hits = 0; n = 0
        for d in range(50): ask(g, doc=f"hot-{d}", organic=False)                   # warm the victim's working set
        for rnd in range(10):
            for d in range(50):
                for _ in range(rate): ask(g, user="mallory")                          # attacker: organic busters, refused
                _, ran = ask(g, doc=f"hot-{d}", organic=False); hits += (ran == 0); n += 1
        print(f"  attacker requests per victim request = {rate:2d}  ->  victim hit rate {hits / n:6.1%}")''',
'''        c = BoundedLRU(100); g = graph(c); per_round = []
        for d in range(50): ask(g, doc=f"hot-{d}", organic=False)                   # warm the victim's working set
        for rnd in range(10):
            hits = 0
            for d in range(50):
                for _ in range(rate): ask(g, user="mallory")                          # attacker: organic busters, refused
                _, ran = ask(g, doc=f"hot-{d}", organic=False); hits += (ran == 0)
            per_round.append(hits / 50)
        steady = sum(per_round[1:]) / len(per_round[1:])
        print(f"  attacker requests per victim request = {rate:2d}  ->  victim hit rate: first round {per_round[0]:6.1%}, "
              f"steady state (rounds 2-10) {steady:6.1%}")''')

edit("avail_defense.py",
'''            for d in range(50): ask(gv, doc=f"hot-{d}", organic=False)
            hits = n = 0
            for _ in range(5):
                for d in range(50):
                    for _ in range(rate): ask(ga, user="mallory")
                    hits += ask(gv, doc=f"hot-{d}", organic=False) == 0; n += 1
            row.append(f"{rate:2d}:{hits / n:5.0%}")''',
'''            for d in range(50): ask(gv, doc=f"hot-{d}", organic=False)
            per_round = []
            for _ in range(10):
                hits = 0
                for d in range(50):
                    for _ in range(rate): ask(ga, user="mallory")
                    hits += ask(gv, doc=f"hot-{d}", organic=False) == 0
                per_round.append(hits / 50)
            row.append(f"{rate:2d}: first {per_round[0]:4.0%} steady {sum(per_round[1:]) / 9:4.0%}")''')
