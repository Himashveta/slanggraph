# Grant-action fidelity engine

Infers a least-privilege manifest from a tool's source code, rates how faithfully that
manifest describes what the code really does, and then tests the claim by running the tool
on generated hostile inputs.

## What it does, in order

1. **analyze.py** parses a tool with `ast`, finds its side effects (sinks: `open`, `Path.*`,
   `os.open`, `subprocess`, `urlopen`, injected `Database`/`Mailer`/... methods, module-level
   state) and records how each resource is built from the parameters (direct, join, f-string,
   dict key, attribute). It also notes `try/except OSError` around a sink (-> `want`) and
   `if param == "literal"` guards (-> `map`).
2. **classify.py** turns each sink into a manifest rule and rates it:
   `EXACT`, `SYNTHESIZED` (needs a generated normalizer), `UNREPRESENTABLE` (the manifest
   language cannot bound the real effect) or `UNKNOWN`. Every rating carries findings with
   `file:line` evidence.
3. **emit.py / normalizers.py** write the classes and tool blocks, and supply generated
   normalizers (parent-directory write normalizer, delimiter-join normalizers, URL origin).
4. **oracle.py** derives a role for each parameter (path component, SQL fragment, URL, ...),
   generates hostile values for that role, expands the manifest (denial = fail closed), runs
   the tool with its effects observed, and reports any effect not covered by the grant. It also
   runs the *naive* manifest (plain `@{a}/@{b}`) so the divergence the engine fixes is visible.
5. **report.py** merges everything; the final rating is downgraded if the oracle finds a
   divergence the static pass missed.

6. **declared.py** compares the authority a tool *declares* (an `@effects` decorator in its file, or
   `declared.json` quoting the repo's example wrappers) with what the code needs: `OVERPRIVILEGE`
   (declared, not needed), `UNDERDECLARED` (needed, not declared), `RESOURCE_ARG_MISMATCH`.
7. **Trace evidence.** The oracle records which source lines run; each rule is `exercised` or not,
   and gets `high` / `medium` / `low` confidence (high = rated EXACT/SYNTHESIZED, executed, no divergence).
8. **boundary.py** treats a literal directory prefix in a pattern (e.g. `/var/reports/@{year}.csv`) as the
   intended boundary, sends traversal payloads through the real normalizer in a temp tree, and reports
   `BOUNDARY_ESCAPE` with a counterexample. The normalizer canonicalizes but does not confine.
9. **enforce.py** runs each enforceable tool through the real framework (`cedar_security`, ToolNode, the real
   Cedar CLI): authorized call, escape attempt, unauthorized principal. A denied call must not run the tool
   body. The principal-side Cedar policy is a generated **suggestion**, labeled as such. Cedar schema,
   entities, policies and requests for every run are saved in `results/artifacts/`. Classes declared
   `enforced_by broker/kernel/framework` are reported NOT ENFORCEABLE: this framework build registers only
   a trusted-tool enforcer, so it refuses those calls.

## Where each requirement of the assignment is covered

| Requirement | Where |
| --- | --- |
| resources a tool can access / operation on each | analyze.py sinks, classify.py rules |
| which arguments determine identity / which normalizer | patterns in classify.py, CLASS_TABLE + generated normalizers |
| always required vs conditional | `need`/`want` from try/except; `map` from `if param == literal` |
| overprivilege vs the implementation | declared.py (declared vs needed effects) |
| evidence, uncertainty, uncovered paths | `file:line` evidence, `exercised`, confidence, `uncovered_sinks` |
| hostile inputs escaping the boundary | oracle.py (grant vs effect) and boundary.py (literal prefix) |
| Cedar per invocation, exact grant, inspectable artifacts | enforce.py, `results/artifacts/` |
| runtime behavior within the grant | oracle.py observed effects vs expanded grant |
| fail closed, missing authority prevents the tool running | enforce.py (`tool_body_ran`), unmapped map values in the oracle |

## Run it

    cd ~/slanggraph/libs/prebuilt
    export PATH=$HOME/.cargo/bin:$PATH          # the real Cedar CLI must be on PATH (or pass --cedar PATH)
    uv run python ../../student/policy_inference/infer.py            # all targets, oracle + end to end
    uv run python ../../student/policy_inference/infer.py --no-oracle
    uv run python ../../student/policy_inference/infer.py --file PATH/tools.py --tools f,g
    uv run python ../../student/policy_inference/evaluate.py
    uv run pytest ../../student/policy_inference/tests -q

Output goes to `results/` (`report.md`, `report.json`, `manifests.slp`, `manifests_naive.slp`).

## Read this before you claim results

* `ground_truth.json` is a **draft written from the same analysis that built the engine**.
  Scores against it are not independent evidence. Review each tool, set `"reviewed": true`,
  and, more importantly, write ground truth for **new tools before you run the engine on them**
  (held-out set). Only that gives a defensible precision/recall number.
* The oracle imports and executes tool modules. Run it only on code you trust. Filesystem
  payloads stay inside a temporary directory; subprocess and urlopen are replaced by recorders.

## Known limits (say these in the report)

* Intra-procedural: a tool that delegates to a helper or an adapter object (e.g. the pump
  example's `adapter.execute`) is not followed. Nested functions and methods are not analyzed.
* One selector parameter per tool for `map`; only `==` guards.
* End-to-end enforcement is only exercised for file classes (trusted_tool). Everything else needs a broker,
  scoped credential or kernel adapter that this repo does not provide; designing those is future work.
* The Cedar policy the engine writes is a template (permit under a directory); it is not derived from any
  organizational intent.
* Trace evidence comes from generated inputs, not from user-supplied examples or production traces.
* The oracle does not model redirects, row-level SQL predicates, or time-of-check/time-of-use
  swaps (those need enforcement at the open, not a normalizer).
* `enforced_by` choices in `emit.CLASS_TABLE` are declarations, not enforcement.
* `queue_mail`-style tools (mutating module state) are reported `UNKNOWN`: the code alone cannot
  decide whether that is a mail class.
* The sink tables are small on purpose; add APIs in `analyze.INTERFACES` / `FS_METHODS`.

## v3 (Dec 5): engine extensions found by connecting the engine to the kernel layer

Running the engine on the `kernel_enforce` tools exposed four limits; each is now handled:

| Limit | Fix | Finding / test |
| --- | --- | --- |
| Paths built from a config helper (`_work()` reading an env var) were UNKNOWN | zero-argument helpers returning `os.environ[...]` become manifest constants `${VAR}`; inline env reads too | `test_config_helper_and_multipart_join_become_one_pattern`, `test_inline_environment_read_is_a_constant` |
| Only single-level joins became patterns; the joined normalizer took exactly one `\|` | nested `os.path.join(a, b, c)` -> `a\|b\|c`; normalizer joins N parts with os.path.join semantics | `test_multipart_join_normalizer_matches_os_path_join` |
| Intra-procedural only | calls to same-module functions are followed one level (depth <= 2) with arguments bound | `test_called_function_is_followed_with_arguments_bound` |
| `http.client`, `socket.create_connection`, `os.remove/rename/chmod/truncate`, `shutil.copy/move`, `os.system` were invisible; a tool using only them was rated **EXACT with an empty manifest** | new sinks; import aliases resolved; loops over literal tuples bound per element; **any unrecognised call under an I/O module becomes `UNRECOGNIZED_IO` and fidelity UNKNOWN, never EXACT** | `FIXED_DESTINATION`, `HOST_FROM_URL`, `METADATA_CHANGE`, `UNRECOGNIZED_IO` findings and their tests |

Config constants (`${VAR}`) must be bound to deployment values before the manifest is parsed by slangGraph.
`criteria45.py` prints success criteria 4 (spellings -> one selector) and 5 (bad input fails closed) for every normalizer.
