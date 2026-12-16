# Kernel lowering of tool grants — prototype

**Question.** Given a tool's declared grants, what is the tightest Landlock/seccomp policy that still lets the tool work,
how much authority does the kernel leave open anyway, and which attacks does each layer stop?

## Reproduce every result

Run these from the repository root (`~/slanggraph`). You need Linux with Landlock: ABI ≥ 1 for files, and
ABI ≥ 4 (kernel ≥ 6.7) for the network rules.

```bash
cd ~/slanggraph
K=student/kernel_enforce
python3 -c "import sys; sys.path.insert(0, '$K'); import landlock; print('Landlock ABI', landlock.abi())"   # 0 = unavailable
(cd libs/prebuilt && uv sync)
sg() { (cd libs/prebuilt && uv run python "../../student/kernel_enforce/$1" "${@:2}"); }
```

**Prototype experiments.** These use the standard library only and write their own result files.

```bash
python3 $K/evaluate.py      | tee $K/results.txt          # tables (1)-(3); also writes results.json
python3 $K/eval_bound.py    | tee $K/results_bound.txt    # decision-bound policies, check-to-use race
python3 $K/eval_net.py      | tee $K/results_net.txt      # destination-pinned networking
python3 $K/eval_more.py                                   # writes results_more.txt
python3 $K/mem_probe.py                                   # writes results_mem.txt
python3 $K/eval_heldout.py                                # held-out tools; writes results_heldout.txt
python3 $K/bridge_engine.py                               # engine -> kernel; writes results_bridge.txt
(cd libs/prebuilt && uv run pytest -q ../../student/kernel_enforce/test_kernel.py)
```

**slangGraph's own security code (fork environment).**

```bash
sg verify_slanggraph_toctou.py      # check-to-lowering race against slangGraph's normalizer and Landlock lowering
sg swap_matrix.py                   # substitution primitives x lowering by name vs pinned inode
sg channels_probe.py                # channels the policy cannot name, under slangGraph's real lowering
sg eval_slanggraph_integration.py   # end to end through ObjectPolicyHostExecutor + Cedar
sg trace_pinned.py                  # one call traced step by step
```

**Upstream patches to slangGraph.** Each test fails before the patch and passes after it, except where the
kernel cannot show the difference, in which case the test is skipped.

```bash
(cd libs/prebuilt && uv run pytest -q ../../student/kernel_enforce/upstream/test_slanggraph_patches.py)   # before
python3 $K/upstream/patch_slanggraph.py && git diff --stat libs/prebuilt
(cd libs/prebuilt && uv run pytest -q ../../student/kernel_enforce/upstream/test_slanggraph_patches.py)   # after
git checkout -- libs/prebuilt/langgraph/prebuilt/security                                                  # undo
```

`fix_tool.py` and `fix_toolcall.py` are one-time edits to `eval_slanggraph_integration.py` that have already
been applied, so you don't need to run them.

## Files (read in this order)
| file | what it is |
|---|---|
| landlock.py | ctypes wrappers: Landlock rulesets and a small seccomp-BPF builder. No policy logic. |
| tools.py | 7 tools, each with a flaw a manifest cannot see (join override, shell=True, header injection, ...) |
| manifests.slp | declared grants, written by hand in a subset of the `.slp` grammar |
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

## Scope and limitations
- The manifest loader is a stand-in grammar, not slangGraph's real `.slp` / Cedar path. "Mediation" here is a model
  of argument-level checking (naive vs strict), not the real `cedar_security` harness.
- The tracer is a Python audit hook: it sees Python-level opens, listdir, connect, Popen. It does NOT see what a child
  process (`wc`) opens; that is guessed from absolute paths on the command line (marked `heuristic`). `strace -f` is the upgrade.
- Seven tools, one author, one machine. Attacks were written by the same person who wrote the tools. Held-out tools are evaluated separately (`eval_heldout.py`).
- Landlock restricts the *process*, applied here per call in a fresh child. A long-lived worker would need one policy for
  the union of all its tools.
- `exec` grants imply a baseline (`/bin/sh`, libraries, `/dev/null`); that baseline is excluded from residual counts.

## More experiments and supporting files

These also run from the fork environment, using the `sg` helper defined above:

```bash
sg audit/run_audit.py sql mail net fs | tee $K/audit/results_audit.txt    # backend-grounded audit per object class
sg diff/normalizer_diff.py            # slangGraph's real normalizers vs what SQLite / email parsing act on
sg diff/sql_differential.py           # the sql class alone: Cedar's selector vs tables SQLite really reads
```

| File | Role |
|---|---|
| `heldout_tools.py`, `heldout.slp`, `heldout_cases.json` | held-out tools, manifests and cases, with predictions written and committed **before** any run |
| `results_heldout_prereg.txt` | first run of `eval_heldout.py` on the pre-registered predictions |
| `results_heldout_postfix.txt` | the same evaluation after the fixes that run motivated; `results_heldout.txt` is the latest run |
| `sg_harness.py`, `slang_pinned.py` | shared setup for slangGraph's ObjectPolicyHostExecutor + Cedar; the identity-pinned enforcer and dispatcher |
| `crosslayer.py` | which kernel mechanism closes each channel the policy cannot name, per Landlock ABI |
| `fix310.py`, `fix_tool.py`, `fix_toolcall.py` | one-time source edits (Python 3.10 and slangGraph API changes), already applied |
