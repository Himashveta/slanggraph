# Kernel lowering of tool grants — prototype

**Question.** Given a tool's declared grants, what is the tightest Landlock/seccomp policy that still lets the tool work,
how much authority does the kernel leave open anyway, and which attacks does each layer stop?

## Run
    python3 evaluate.py          # prints the three tables, writes results.json
    python3 eval_bound.py        # decision-bound policies
    python3 eval_net.py          # destination-pinned networking
    python3 eval_more.py         # divergence, concurrent race, overhead (writes results_more.txt)
    python3 -m pytest -q test_kernel.py
Needs Linux >= 5.13 with Landlock (net rules need ABI >= 4, i.e. kernel >= 6.7). Check yours first:
    python3 -c "import landlock; print(landlock.abi())"     # 0 = unavailable

## Files (read in this order)
| file | what it is |
|---|---|
| landlock.py | ctypes wrappers: Landlock rulesets and a small seccomp-BPF builder. No policy logic. |
| tools.py | 7 tools, each with a flaw a manifest cannot see (join override, shell=True, header injection, ...) |
| manifests.slp | declared grants (subset grammar; replace with your engine's .slp output) |
| policy.py | manifest parser; two mediators; trace -> effects; static / hybrid / trace-exact lowering; residual |
| runner.py | child process: applies policy to itself, optionally traces with an audit hook, runs one call |
| evaluate.py | fixture tree + experiments (1)(2)(3) |
| instantiate.py | decision-bound policies: pin approved objects (files as O_PATH fds, a pre-connected socket) per call |
| eval_bound.py | attacks + check-to-use races under static vs decision-bound policies |
| eval_net.py | hidden exfiltration: port-scoped Landlock vs destination-pinned socket |
| manifests_extra.slp | manifests for the two divergence tools |
| eval_more.py | (a) divergence detection, (b) concurrent race vs object-level ACL, (c) overhead |

## The three mechanisms
1. **Hybrid inference** (`effects_from_trace`, `diff_trace`): declared grants are the upper bound, a benign trace is the
   lower bound. Observed-but-undeclared = UNDERDECLARED; declared-but-never-seen = UNEXERCISED (uncertainty).
2. **Lowering + residual** (`lower_*`, `residual`): grant -> kernel rule, then count what the rule allows beyond the grant.
3. **Differential enforcement** (`evaluate.py` 3a/3b): attack x layer matrix and false-deny on held-out benign inputs.

## What this prototype is NOT (say this before anyone asks)
- The manifest loader is a stand-in grammar, not your engine's real `.slp` / Cedar path. "Mediation" here is a model
  of argument-level checking (naive vs strict), not the real `cedar_security` harness.
- The tracer is a Python audit hook: it sees Python-level opens, listdir, connect, Popen. It does NOT see what a child
  process (`wc`) opens; that is guessed from absolute paths on the command line (marked `heuristic`). `strace -f` is the upgrade.
- Seven tools, one author, one machine. Attacks were written by the same person who wrote the tools. No held-out tools yet.
- Landlock restricts the *process*, applied here per call in a fresh child. A long-lived worker would need one policy for
  the union of all its tools.
- `exec` grants imply a baseline (`/bin/sh`, libraries, `/dev/null`); that baseline is excluded from residual counts.

## Things to work out yourself (for the defense)
- Why must the exec rule include READ_FILE? (see the bisect in policy.py comment; try removing it)
- Why does `save_summary` have `any_name_create = True` even though its manifest names one file?
- Trace `count_lines` by hand: which audit events fire, which does `diff_trace` flag, why does `k_trace` bless the sidecar write?
- Why does X2 survive `med_strict` but not the kernel, and why does X1 not survive it?
- Why can no row in this table fix F2 or M1/M2 with Landlock or seccomp?
