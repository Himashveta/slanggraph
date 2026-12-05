# Tracing one call through PinnedLandlockDispatcher

Run it first and keep the output beside this page:

    cd ~/slanggraph/libs/prebuilt && uv run python ../../student/kernel_enforce/trace_pinned.py

The output labels every step `[S#]` (slangGraph's side) or `[D#]` (the dispatcher). Trace A is a normal call and trace B is the attack.

## slangGraph's side (decision)

| step | where in the code | what happens | what to say at the pitch |
|---|---|---|---|
| S1 | `ToolCall(args={"path": ...})` | The agent asks to run `read_file` on a path. | "The request names a file." |
| S2 | `slang_pinned.fs_pinned_realpath` | Resolves the path the same way slangGraph's `fs.realpath` does, **and** records `dev` and `ino`. | "We record *which file*, not only *which name*." |
| S3 | `SecurityManifest.expand` (object_policy.py) | The manifest line `kfs read @{path}` becomes one exact grant line carrying selector, attributes and `enforcer=kernel`. | "The identity is now part of the grant, so it's also inside the grant's digest." |
| S4 | `CedarObjectAuthorizer.authorize` (object_policy.py, line 536) | Cedar checks three things: the owner policy (the tool may request this line), the principal policy (alice may read this selector) and MAC. Any failure on a `need` line denies the call. | "Cedar decides on that exact grant." |
| S5 | `ObjectPolicyHostExecutor._verify_result` (object_policy.py) | After dispatch, slangGraph checks the receipt: digest matches, mode is ENFORCED, every line is reported, no unexplained UNSUPPORTED. | "slangGraph trusts this receipt, so the receipt must be true." |
| S6 | | Result or denial. | |

## Dispatcher side (enforcement), in `PinnedLandlockDispatcher.invoke`

| step | code | why it matters |
|---|---|---|
| D1 | receives `grant` | This is exactly what Cedar approved; nothing else. |
| D2 | `before_lowering` hook (experiment only) | Puts the attacker in the window between decision and enforcement. Trace B uses it. |
| D3 | `os.open(selector, O_PATH)` then `fstat` | Gets a handle on whatever is at that name **now**. |
| D4 | read `dev`/`ino` from the grant line | What Cedar decided on. |
| D5 | compare | If they differ, a different file sits at that name, so refuse before anything runs. The comparison is made on the descriptor we will use, so no window remains between checking and using. |
| D6 | build rules from the descriptor, not the name | The Landlock rule is attached to the inode behind the descriptor. Later swaps of the name cannot move it. |
| D7 | fork, then the child applies Landlock to itself, then runs the tool | Landlock cannot be undone, so the tool body is confined even if it misbehaves. |
| D8 | build the receipt | Reports EXACT only because the kernel enforces the decided inode. |

## Contrast with slangGraph today

- **`_TrustedInProcessDispatcher`** skips D3 to D7 entirely. It calls the tool in-process and writes EXACT for every line.
- **Lowering by name** (`build_ruleset` then `open_path_descriptor`) does D3 by name with `openat2`. That blocks absolute symlinks but follows relative ones, and it has no D4 or D5. In trace B the rule lands on `secret/key.txt`.

## Check yourself (answers below)

1. In trace B, which step stops the attack, and does the tool body ever run?
2. Why is it not enough to compare the *path string* at D5?
3. Suppose the attacker swaps the file *after* D6, while the child is starting. Who stops the read, and why?
4. Why must `dev`/`ino` be declared as class `attributes`? (Hint: `ObjectClassRegistry.normalize`.)
5. What legitimate action does identity binding also refuse?
6. Why does the child get read access to the Python runtime roots, and does that weaken the result?

<details><summary>Answers</summary>

1. D5. The inode at the name no longer matches the grant, so `HostExecutionDenied` is raised before the fork. The tool never runs.
2. After the swap the string is unchanged (`.../notes/report.txt`); only the object behind it changed. Identity is the only thing that differs.
3. Landlock. The rule names the original inode (D6), the tool's `open()` follows the new symlink to a different inode, and the kernel returns EACCES.
4. `normalize` rejects attributes the class doesn't declare. Declared attributes also become fields in Cedar's schema and enter the grant digest, which ties the identity to the decision.
5. A save that replaces the file with a new inode (editors writing through rename). The grant then names an inode that no longer exists at that name, so the call is refused.
6. The child must still import Python code after Landlock is applied. Those roots are read-only and contain no task data, so they are baseline authority and are reported separately from residual authority. The secret is under /tmp, outside them.
</details>
