# Cache audit: attacks and defenses for LangGraph's node cache

This directory holds every script and result behind the report *Remembered Decisions: Cache Confusion and
Availability Attacks on LangGraph's Node Cache* (Himashveta Kumar, CSE 544, Fall 2026).

**In one sentence:** LangGraph's node cache stores an answer under a key made from the node's input only, so it
cannot tell who asked, which agent answered, or what has changed; this directory shows the resulting attacks on
confidentiality, integrity and availability, measures them, and evaluates defenses, including a prototype fix
for LangGraph itself.

> **Disclosure.** The cross-assistant and cross-user attacks affect the current LangGraph release (1.3.3).
> They will be reported privately to the LangGraph maintainers. Please do not publish this directory
> until that report has been answered.

---

## 1. Setup

Everything runs on Linux with Python 3.10+ and [`uv`](https://docs.astral.sh/uv/).
No API keys and no GitHub token are needed: a deterministic stand-in replaces the LLM.

There are three environments. Each script below says which one it uses.

| Environment | What it is | How to get it |
|---|---|---|
| **fork** | this repository's LangGraph fork (with slangGraph) | `cd libs/prebuilt && uv sync` (run scripts from `libs/prebuilt` with `uv run python ...`) |
| **server** | stock LangGraph 1.3.3 + LangGraph Server (`langgraph dev`) | created automatically by `agent_server/run_server_test.sh` in `agent_server/.venv` |
| **prototype** | LangGraph 1.3.3 + the proposed fix | section 6 below (`~/langgraph-proto/.venv`) |

### Unpatched vs patched fork

Early in the project I wrote a slangGraph-specific fix (v1/v2: key by principal and policy, HMAC each entry).
To measure *upstream* behaviour, the fork's two changed files are swapped back to their originals:

```bash
BASE=$(git log --reverse --format=%H -S slangGraph-cache-security-patch -- libs/langgraph | head -1)^
unpatch() { git checkout -q $BASE -- libs/langgraph/langgraph/pregel/_algo.py libs/langgraph/langgraph/graph/state.py \
            && rm -f libs/langgraph/langgraph/_internal/_security_cache.py; }   # upstream behaviour
repatch() { git checkout -q HEAD -- libs/langgraph; }                            # the committed v1 + v2 fix
```

This branch commits the fork **with** my fix: v1 in commit 55fbb5677 and v2 in ce8db0d85. `unpatch` restores the two
files from the commit before v1, which is upstream behaviour, and `repatch` restores the committed fix.
`patch_cache_security.py` (v1) and `patch_cache_security_v2.py` (v2) rebuild the fix from the upstream files.

---

## 2. Attacks (main results)

All commands run from the repository root unless noted. "fork" scripts run from `libs/prebuilt`:
`cd libs/prebuilt && uv run python ../../student/cache_audit/<script>.py`.

| Attack (property) | Script | Env | Result file | What you should see |
|---|---|---|---|---|
| Decision planting between agents built by one factory (I) | `decision_replay.py` | fork | `results_decision_replay.txt` | globex bot: `model_calls=0`, `delete all` in globex |
| Decision planting between assistants of one graph (I) | `assistants_probe.py` | fork | `results_assistants_unpatched.txt` | support assistant: `(0, [('delete', 'all')], ...)` |
| **Decision planting on LangGraph Server** (I) | `agent_server/run_server_test.sh` | server | `results_agent_server.txt` | `support assistant (globex), after admin : (0, [...tenant=globex])` |
| **Cross-user leak on LangGraph Server with authentication** (C) | `agent_server_users/run_server_test.sh` | server | `results_users_server.txt` | `u_shared ... ALICE-PRIVATE-NOTE ... <- LEAK` |
| Cross-agent leak through shared labels (C) | `confusion_probe.py --label unpatched` | fork | `results_confusion_unpatched.txt` | `B SERVED A` for ToolNode / factory / partial / lambda |
| Store, code version, thread, phantom effects (C/I) | `cache_data_probe.py --label unpatched` | fork | `results_data_unpatched.txt` | stale Store value, `computed-by-v1` after deploying v2 |
| Flooding, TTL, cached failures, degradation, flush (A) | `availprobe.py --label unpatched` | fork | `results_avail_unpatched.txt` | `hit-rate= 0.0%`, `246.4x`, `301` entries left, `victim hit rate 5.0%` |
| Forum-recommended `create_agent` setup (C/I) | `create_agent_probe.py` | server | `results_create_agent.txt` | bob gets `ALICE-PRIVATE-NOTE`; `FALSE COMPLETION` |
| Two server replicas, in-memory vs shared SQLite | `agent_server_replicas/run_replicas_test.sh` | server | `results_replicas.txt` | in-memory: `not planted`; shared SQLite: `PLANTED across replicas` |
| Provider-like model (ids, planting) | `llm_probe.py --model stub` | server | `results_llm_stub.txt` | fresh ids `0/5` hits; E3 `PLANTED` |

Run `create_agent_probe.py` and `llm_probe.py` with the server environment (they need `langchain`):

```bash
uv pip install -q --python student/cache_audit/agent_server/.venv langchain
student/cache_audit/agent_server/.venv/bin/python student/cache_audit/create_agent_probe.py
student/cache_audit/agent_server/.venv/bin/python student/cache_audit/llm_probe.py --model stub
```

`llm_probe.py` also accepts a real model (`--model openai:gpt-4o-mini`, with that provider's package and API
key). The report uses only the stand-in.

### Earlier slangGraph-path results (course framework)

These use slangGraph's Cedar authorization and were the starting point of the audit.

| Result | Script | Result file |
|---|---|---|
| bob receives alice's secret with 0 Cedar calls; revocation fails | `cache_bypass.py`, `cache_deep.py` | `results_bypass.txt`, `results_deep_*.txt` |
| checkpointer vs node cache (principal, HMAC) | `checkpoint_probe.py` | `results_checkpoint.txt` |
| runtime context, tampered entry served, serializer | `context_probe.py`, `tamper_probe.py`, `tamper_probe_v2.py`, `serde_mem_probe.py` | `results_context.txt`, `results_tamper*.txt`, `results_serde_mem.txt` |
| the four key-building sites (node, Send, error handler, `@task`) | `replay_matrix.py`, `send_bypass.py`, `r1_debug.py` | `results_replay_*.txt`, `results_send.txt`, `results_r1_debug.txt` |
| v1/v2 fix regression check | (LangGraph tests) | `REGRESSION.md` |

No exploit was written for the serializer: only type rebuilding was measured.

---

## 3. Measurement tools (reusable)

- **`keyprobe.py`**: two-sided differential testing of a cache key.
  *Input:* a small target module (`targets/`) exposing `build(cache)`, a seed request, its config and context.
  *Generates:* one mutation at a time, of an input field (precision) or a context dimension (soundness).
  *Violation:* a hit whose answer differs from a cache-off reference run (leak), or a miss whose answer equals the
  baseline (redundant key element, usable for flooding).

  ```bash
  cd libs/prebuilt && uv run python ../../student/cache_audit/keyprobe.py ../../student/cache_audit/targets/plain_support_agent.py
  ```
  Output: `results_keyprobe_plain.txt`. Thread and session ids are correctly *not* flagged (oracle check).
- **`availprobe.py`**: measures flooding, TTL behaviour, cached failures, degradation and flush effects.
- **`prevalence.py`**: optional GitHub code search for public `CachePolicy` usage; prints totals only. Needs a
  GitHub token, so it was **not run** for the report.

---

## 4. Defense investigation (no LangGraph change)

| Question | Script | Env | Result file | Finding |
|---|---|---|---|---|
| Can a key function see the user or context? | (checked inside `defense_options.py`) | fork | `results_defense_options.txt` | No: `get_config()`/`get_runtime()` raise |
| Scope stamp vs one cache per assistant | `defense_options.py` | fork | `results_defense_options.txt` | both block planting; repeats still hit |
| Same, on LangGraph Server | `agent_server_defense/run_server_test.sh` | server | `results_defense_server.txt` | factory must keep one cache per assistant *across runs* |
| Is per-assistant scope enough? | `agent_server_users/run_server_test.sh` | server | `results_users_server.txt` | no: users of one assistant still leak; assistant **+ user** works |
| Availability limits | `guarded_cache.py`, `avail_defense.py` | fork | `results_avail_defense.txt` | GuardedCache bounds size, fixes TTL and cached failures; only per-user caches stop degradation |

---

## 5. Server experiments in detail

Each `agent_server*/` directory holds `graph.py` (graphs served), `langgraph.json` (server config), `client.py`
(drives the server through the official SDK) and a run script. The run script installs `langgraph-cli[inmem]`
into `agent_server/.venv` on first use (the other directories link to it), starts `langgraph dev` on a free
local port, runs the client, stops the server and prints the server-side event log (model calls and tool runs).

```bash
cd student/cache_audit/agent_server && ./run_server_test.sh
```

Nothing leaves the machine: the server listens on `127.0.0.1` only.

---

## 6. Prototype of the upstream fix (LangGraph 1.3.3)

The prototype scopes every cache entry by **node instance** (code, immutable captured values, `partial`
arguments, a ToolNode's tools) and **run identity** (assistant, authenticated user, configuration, runtime
context); ignores message and tool-call ids in the default key; does not cache tool errors; and adds a
per-namespace size bound and active expiry. It is built on a **separate clean copy** of LangGraph; this
repository's fork is not modified.

```bash
cd ~ && git clone -q --depth 1 --branch 1.3.3 https://github.com/langchain-ai/langgraph.git langgraph-proto
python3 ~/slanggraph/student/cache_audit/apply_prototype.py ~/langgraph-proto     # 21 checked edits + new module
cd ~/langgraph-proto && uv venv -q .venv && \
  uv pip install -q --python .venv -e libs/checkpoint -e libs/langgraph -e libs/prebuilt -e libs/checkpoint-sqlite langchain
cd ~/slanggraph/student/cache_audit
agent_server/.venv/bin/python proposal_eval.py          # stock 1.3.3
~/langgraph-proto/.venv/bin/python proposal_eval.py      # prototype
```

| File | Content |
|---|---|
| `cache_scope_module.py`, `apply_prototype.py` | the prototype (new module + exact edits to 1.3.3) |
| `cache_scope_prototype.patch` | the same change as a git patch |
| `results_proposal_eval.txt` | every attack, stock vs prototype |
| `results_proposal_overhead.txt` | per-call time, 3 runs each |
| `results_proposal_tests.txt` | LangGraph's own tests on the prototype (963 pass; the same 4 fail on stock 1.3.3) |

---

## 7. What is automatic and what is manual

| Finding | How it was found |
|---|---|
| user, tenant, Store, code-version, policy dimensions; redundant ids | keyprobe (automatic) |
| flooding, TTL, cached failures, degradation, flush | availprobe (automatic measurement) |
| decision planting, cross-user and cross-agent leakage | read LangGraph's labelling code, then scripted and measured |
| Send / `@task` / error-handler key sites, tampering, serializer | manual |

## 8. Limits

- No real LLM: a deterministic, provider-like stand-in is used. The attacks depend on caching and replay, not
  on what the model decides.
- Server results come from `langgraph dev`, not the full production stack. In-memory caches leak only within
  one server process; a shared SQLite/Redis cache leaks across processes.
- Degradation was measured on a simulated size-limited LRU cache.
- Prevalence in real deployments was not counted.
- The prototype is a research prototype, not reviewed by the LangGraph maintainers; it does not cover the Store.

## 9. Reproduce every result, in order

Run every block from the repository root (`~/slanggraph`). Each command writes the result file named in
sections 2 to 6, and you can compare it with the committed copy using `git diff`.

### 9.0 Environments and helpers

```bash
cd ~/slanggraph
(cd libs/prebuilt && uv sync)                                  # "fork" environment
R=student/cache_audit
fork() { (cd libs/prebuilt && uv run python "../../student/cache_audit/$1" "${@:2}"); }
SRV=$R/agent_server/.venv/bin/python                           # "server" environment (made in 9.2)
BASE=$(git log --reverse --format=%H -S slangGraph-cache-security-patch -- libs/langgraph | head -1)^
unpatch() { git checkout -q $BASE -- libs/langgraph/langgraph/pregel/_algo.py libs/langgraph/langgraph/graph/state.py \
            && rm -f libs/langgraph/langgraph/_internal/_security_cache.py; }   # upstream behaviour
repatch() { git checkout -q HEAD -- libs/langgraph; }                            # the committed v1 + v2 fix
```

### 9.1 Unpatched fork (upstream behaviour)

```bash
unpatch
fork decision_replay.py --label unpatched   | tee $R/results_decision_replay.txt
fork assistants_probe.py                    | tee $R/results_assistants_unpatched.txt
fork confusion_probe.py --label unpatched   | tee $R/results_confusion_unpatched.txt
fork cache_data_probe.py --label unpatched  | tee $R/results_data_unpatched.txt
fork availprobe.py --label unpatched        | tee $R/results_avail_unpatched.txt
fork keyprobe.py ../../student/cache_audit/targets/plain_support_agent.py     | tee $R/results_keyprobe_plain.txt
fork keyprobe.py ../../student/cache_audit/targets/slanggraph_cedar_tool.py   | tee $R/results_keyprobe_cedar_unpatched.txt
fork defense_options.py                     | tee $R/results_defense_options.txt
fork avail_defense.py                       | tee $R/results_avail_defense.txt
# earlier slangGraph-path results
fork cache_bypass.py                        | tee $R/results_bypass.txt
fork cache_deep.py                          | tee $R/results_deep_unpatched.txt
fork checkpoint_probe.py                    | tee $R/results_checkpoint.txt
fork context_probe.py                       | tee $R/results_context.txt
fork integrity_probe.py                     | tee $R/results_integrity.txt
fork tamper_probe.py                        | tee $R/results_tamper.txt
fork serde_mem_probe.py                     | tee $R/results_serde_mem.txt
fork replay_matrix.py --label unpatched     | tee $R/results_replay_unpatched.txt
fork r1_debug.py                            | tee $R/results_r1_debug.txt
```

### 9.2 LangGraph Server (stock LangGraph 1.3.3)

Each run script starts `langgraph dev` on a free local port, runs the client and stops the server. The first
run builds `agent_server/.venv`, and the other directories link to it.

```bash
(cd $R/agent_server && ./run_server_test.sh)            2>&1 | tee $R/results_agent_server.txt
(cd $R/agent_server_defense && ./run_server_test.sh)    2>&1 | tee $R/results_defense_server.txt
(cd $R/agent_server_users && ./run_server_test.sh)      2>&1 | tee $R/results_users_server.txt
(cd $R/agent_server_replicas && ./run_replicas_test.sh) 2>&1 | tee $R/results_replicas.txt
uv pip install -q --python $R/agent_server/.venv langchain
$SRV $R/create_agent_probe.py                           2>&1 | tee $R/results_create_agent.txt
$SRV $R/llm_probe.py --model stub                       2>&1 | tee $R/results_llm_stub.txt
```

### 9.3 Patched fork (my slangGraph fix, v1 + v2)

```bash
repatch
fork confusion_probe.py --label patched     | tee $R/results_confusion_patched.txt
fork cache_data_probe.py --label patched    | tee $R/results_data_patched.txt
fork availprobe.py --label patched          | tee $R/results_avail_patched.txt
fork keyprobe.py ../../student/cache_audit/targets/slanggraph_cedar_tool.py   | tee $R/results_keyprobe_cedar_patched.txt
fork replay_matrix.py --label patched       | tee $R/results_replay_patched.txt
fork cache_bypass.py                        | tee $R/results_bypass_v2.txt
fork cache_deep.py                          | tee $R/results_deep_v2.txt
fork tamper_probe_v2.py                     | tee $R/results_tamper_v2.txt
fork send_bypass.py                         | tee $R/results_send.txt
```

`results_deep_patched.txt`, `results_after_fix.txt` and `REGRESSION.md` record the earlier v1-only state. To
reproduce them, run `unpatch && python3 $R/patch_cache_security.py`, then `repatch`.

`results_replay_r1r2_unpatched.txt` and `results_replay_r1r2_patched.txt` are the R1 (node error-handler) and R2
sections of `replay_matrix.py`, saved separately while I debugged those paths with `r1_debug.py`.
`agent_server_users/auth.py` is the custom authentication for that server experiment. The bearer token is the user name.

### 9.4 Prototype of the upstream fix

```bash
cd ~ && git clone -q --depth 1 --branch 1.3.3 https://github.com/langchain-ai/langgraph.git langgraph-proto
python3 ~/slanggraph/student/cache_audit/apply_prototype.py ~/langgraph-proto
python3 ~/slanggraph/student/cache_audit/apply_rebind.py ~/langgraph-proto      # tool_call_id rebinding on replay
cd ~/langgraph-proto && uv venv -q .venv && \
  uv pip install -q --python .venv -e libs/checkpoint -e libs/langgraph -e libs/prebuilt -e libs/checkpoint-sqlite langchain
cd ~/slanggraph/student/cache_audit
{ agent_server/.venv/bin/python proposal_eval.py; ~/langgraph-proto/.venv/bin/python proposal_eval.py; } 2>&1 \
  | grep -v Warning | tee results_proposal_eval.txt
for r in 1 2 3; do agent_server/.venv/bin/python proposal_overhead.py; ~/langgraph-proto/.venv/bin/python proposal_overhead.py; done 2>&1 \
  | grep -v Warning | tee results_proposal_overhead.txt
cd ~/langgraph-proto && uv pip install -q --python .venv pytest pytest-mock pytest-xdist syrupy redis "psycopg[binary]" \
  pytest-dotenv pytest-repeat httpx langgraph-sdk langgraph-checkpoint-postgres pycryptodome
cd libs/langgraph && ~/langgraph-proto/.venv/bin/python -m pytest -q -k "not redis and not postgres and not shallow" \
  tests/test_pregel.py tests/test_pregel_async.py tests/test_delta_channel_node_cache.py tests/test_state.py \
  -p no:cacheprovider -n 8 2>&1 | grep -E "^FAILED|passed|failed" | sort -u | tee ~/slanggraph/student/cache_audit/results_proposal_tests.txt
```

`toolcall_id_check.py` and `rebind_edge_tests.py` (output in `results_rebind.txt`) check that a replayed tool
message answers the current tool call: run them with `agent_server/.venv/bin/python` (stock) and
`~/langgraph-proto/.venv/bin/python` (prototype). `fix_degradation.py` made `availprobe.py` and `avail_defense.py`
report the warm-up round and the steady state separately.

Timings in `results_proposal_overhead.txt` depend on the machine. Every other result should match the committed
copy except for ids, temporary paths and timings.

## 10. keyprobe2: generated differential testing (after the course)

`keyprobe2/keyprobe2.py` takes a model of a deployment (the agents that share one cache, example requests, identity
values, and optionally a snapshot of external state) and generates every test itself. It runs four kinds of checks:

- **dependency**: with the cache off, which dimensions change the answer;
- **soundness**: fill the cache under one dimension value, agent or state, then probe under another;
- **precision**: replace every id in the request with a fresh one;
- **oracle**: compare each cached run with the cache-off run on four things: the answer, the change to external
  state, the executions, and whether every tool message answers its tool call.

`keyprobe2/targets/t0`-`t4` model a correct cache use (control), two assistants, two users with revocation, two
agents on one cache, and the forum's `create_agent` configuration. They contain no attacks.

```bash
cd student/cache_audit
PYTHONPATH=keyprobe2/targets agent_server/.venv/bin/python   keyprobe2/keyprobe2.py keyprobe2/targets/t*.py > results_keyprobe2_stock.txt
PYTHONPATH=keyprobe2/targets ~/langgraph-proto/.venv/bin/python keyprobe2/keyprobe2.py keyprobe2/targets/t*.py > results_keyprobe2_prototype.txt
```

Result: 16 findings on stock LangGraph 1.3.3 and 1 on the prototype (revocation).

### 10.1 Conversations, approvals and key collisions; external-bug benchmark

`keyprobe2/keyprobe2_threads.py` adds generated cases for multi-turn threads (T1 cross-thread history, T2 repeated
turn), human-approval resumes (T3) and key collisions (K: `{}` vs `[]`, `1` vs `"1"`, list vs tuple).
`keyprobe2/bench/` holds harnesses for three bugs reported by other people (LangGraph issues #10148, #10174, #9671).
keyprobe2 finds all three: 6 findings on stock 1.3.3 and on the prototype before `apply_rootfixes.py`, 0 after
(`results_bench_*.txt`). Run:

```bash
PYTHONPATH=keyprobe2 agent_server/.venv/bin/python keyprobe2/keyprobe2_threads.py keyprobe2/bench/b*.py
python3 -I apply_rootfixes.py ~/langgraph-proto      # after apply_prototype.py and apply_rebind.py
```

### 10.2 New cache surfaces

`keyprobe2/explore/` covers compiled subgraphs as nodes (e1), runtime context (e2), cached `Command(goto=...)`
routing (e3: a plain user is routed to the admin node) and async `Send` fan-out (e4). Results: 4 findings on stock,
2 on the prototype before `apply_subgraph_fp.py` (subgraphs), and 0 after (`results_explore_*.txt`).
Run it with `PYTHONPATH=keyprobe2:keyprobe2/explore agent_server/.venv/bin/python keyprobe2/keyprobe2.py keyprobe2/explore/e*.py`.

Prototype order on a fresh 1.3.3 clone: `apply_prototype.py`, `apply_rebind.py`, `apply_rootfixes.py`,
`apply_subgraph_fp.py` (all idempotent). `cache_scope_prototype.patch` is the combined diff.
