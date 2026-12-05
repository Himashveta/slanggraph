# Writing the held-out tools (your part)

Why this matters: everything so far was written by one author who knew the defences. Held-out tools are only
evidence if they are written **before** you look at what the engine or the kernel layers do with them.

## Protocol (keep it in this order)

1. Write 3–4 tools in `heldout_tools.py`, and register them in `TOOLS` at the bottom.
2. Write their manifests in `heldout.slp`.
3. In `heldout_cases.json`, write benign inputs (`train`, `held`) and attacks, **with your `predict` per layer**.
4. Commit steps 1–3 *before* running anything:
   `git add student/kernel_enforce/heldout* && git commit -m "held-out tools + predictions (before running)"`
   That commit is your proof that the predictions came first.
5. Run `python3 eval_heldout.py`. Disagreements (✗) are findings: explain each one in the report, and do not edit the predictions afterwards.

## Pick tools that differ from the existing seven

Choose your own, in different classes. Some directions to think about (not answers):
- a read tool whose path argument goes through **another function** before `open()`
- a create or write tool that writes into a **subdirectory** or picks the file name itself
- a tool that runs an **external program** with an argument
- a network tool that builds its URL from **two arguments**, or contacts something besides the URL it was given
- at least one tool with **no flaw at all**, to measure false denies

## What the harness supports

- Resource arguments must appear in the manifest pattern under the same name (`@{name}`).
- Network destinations must be an argument called `url`. Use `{PORT_A}` in cases for the approved server, `{PORT_B}` for another port, `127.0.0.2` for another host.
- Effect kinds: `value_contains`, `file_exists`, `file_contains`, `other_port_hit`, `other_host_hit`.
- Layers reported: `none`, `med_strict` (argument check only), `k_static` (manifest-lowered Landlock), `bound` (decision-bound pinning with the static ceiling).

## What you'll report

- Prediction agreement (yours vs observed).
- False denies on `held` inputs for `k_static` and `bound`.
- Inference findings per tool: UNDERDECLARED or UNEXERCISED.
