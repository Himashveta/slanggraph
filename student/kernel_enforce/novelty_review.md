# Novelty after the related-work sweep

## Already claimed by prior work

### Per-tool kernel sandboxes

Confining each agent tool with unprivileged Linux primitives is already built and published, so lowering a manifest to Landlock per tool is not a contribution on its own. Sandlock runs each command or pipeline stage under Landlock (ABI 6 or later), seccomp-bpf, and a seccomp user-notification supervisor for runtime decisions such as connect destinations; its policies are written by the host, and per-tool MCP use is presented as an integration ([Wang 2026](https://doi.org/10.48550/arXiv.2605.26298)). The same group's per-tool MCP wrapper requires manual capability declarations and lists inferring capabilities from tool descriptions as future work ([Multikernel blog, 2026](https://multikernel.io/2026/03/25/sandlock-mcp-per-tool-sandboxing/)). CompGuard spawns a fresh worker per tool dispatch with Landlock v4 rules, a seccomp filter that blocks UDP and raw sockets, and a loopback proxy that checks SNI and Host headers, all derived from sealed per-tool capability contracts ([Shah 2026](https://doi.org/10.48550/arXiv.2611.19764)). An open-source project runs tool calls under hand-written YAML policies with BPF-LSM, Landlock or audit-hook backends ([least-privilege-agent-sandbox](https://github.com/least-privilege-agent-sandbox/least-privilege-agent-sandbox)). None of these reports a residual-authority metric, but a metric alone is a measurement, not a mechanism.

### Inferring least privilege from code and traces

Mechanism 1 of the earlier prototype (static bound plus trace bound) restates an established idea. SkillScope builds a static execution graph over Agent Skills, screens it with an LLM, and confirms over-privilege by sandboxed replay with the action removed. It reports 94.5% F1 on 200 labelled Skills and enforces by rewriting the Skill bundle, not by kernel policy ([Wu 2026](https://doi.org/10.48550/arXiv.2605.05868)). Mining sandboxes from test-generated executions dates to Android work that blocked sensitive APIs unseen during testing ([Jamrozik 2016](https://doi.org/10.1145/2884781.2884782) (not read in full)). Automatic seccomp filter generation for containers and binaries is also mature ([Rostamipoor 2023](https://doi.org/10.1016/j.cose.2023.103325) (not read in full); [Canella 2021](https://doi.org/10.1145/3474123.3486762) (not read in full)). The prototype's finding that trace-exact policies overfit (5/10 held-out inputs passed) is the known limitation of trace mining, not a new result.

### Argument-level policy at the tool boundary

Policies over tool-call arguments exist, but they stop at the call boundary. Progent gives a JSON-Schema policy language over arguments, checked by a proxy before the call; its guarantees cover the decision to run a call, not what the tool does afterwards ([Shi 2025](https://doi.org/10.48550/arXiv.2504.11703)). SEAgent applies SELinux-style mandatory access control over a graph of agents, tools and data at the agent layer, with hand-written policies ([Ji 2026](https://doi.org/10.48550/arXiv.2601.11893)). MiniScope targets least-privilege authorization for tool-calling agents ([MiniScope 2025](https://doi.org/10.48550/arXiv.2512.11147) (not read in full)).

### Authority from arguments, enforced in the kernel

The closest conceptual ancestor is SHILL, where scripts receive capabilities only as arguments, contracts state the privileges each argument carries, and a TrustedBSD MAC module enforces them on executables ([Moore 2014](https://www.usenix.org/conference/osdi14/technical-sessions/presentation/moore)). SHILL requires rewriting scripts in its own language on FreeBSD 9.2. It cannot separate write from append, and it notes that sandboxed executables that accept paths stay open to confused-deputy attacks within their capabilities.

## The unclaimed gap

In every system above, the argument decision and the kernel policy are computed separately. The mediator approves a name; the sandbox confines a scope fixed before the call. Nothing ties the object the mediator approved to the object the kernel lets the tool touch. A recent position paper rates eleven defenses and concludes that tool-call constraints and sandboxing each leave gaps the other cannot close ([Qu 2026](https://doi.org/10.48550/arXiv.2605.16976)). CompGuard says the same of its own design: argument-level decisions sit in a userland supervisor while the kernel enforces coarse pre-spawn scope ([Shah 2026](https://doi.org/10.48550/arXiv.2611.19764)). This split leaves three gaps, each measured in the prototype:

| gap | concrete case | what closes it today |
|---|---|---|
| resolution divergence | mediator and tool resolve `name` to different files (`os.path.join` with an absolute argument) | only a mediator that happens to model the tool's resolution |
| check-to-use race inside the granted scope | approved `report.txt` swapped for a symlink to a sibling file in the same directory | nothing: a directory-scoped kernel rule allows the sibling |
| pattern-hole residual | `@{name}` or a not-yet-existing file forces a directory-wide Landlock rule | nothing |

## Proposed mechanism: decision-bound kernel policies

The mediator resolves each argument to one concrete object. The trusted parent pins that object as an `O_PATH` descriptor at decision time. For a create grant, it first checks the object is inside the static ceiling, then creates it. The child receives a Landlock layer over those inodes only, stacked under the static manifest ceiling; stacked Landlock domains intersect. Seccomp still removes whole classes such as exec and inet sockets.

This gives four properties by construction:

- **Zero residual.** The file residual of a pinned grant is zero.
- **No check-to-use race.** The rule names the inode chosen at the decision, not the path, so swapping the path afterwards cannot redirect the tool.
- **Garbage arguments fail early.** An injected string that does not name an existing object fails at pinning.
- **Divergence becomes a logged deny.** Any place where the tool resolves differently from the mediator becomes a kernel denial that can be logged as a runtime under-declaration finding.

It differs from SHILL in needing no new language and no kernel module: unmodified Python tools, stock Linux, unprivileged Landlock, policy compiled automatically from the manifest. It differs from Sandlock, CompGuard and the YAML sandbox because the kernel scope is the object approved for this call, not a per-tool contract.

## Feasibility result

On kernel 6.18 with Landlock ABI 7, each cell below is a real tool call in a fresh child process, scored by whether the attack's effect occurred. Codes: M mediator denied, C parent ceiling check, P object could not be pinned, K kernel denied, ESC effect observed.

| attack | strict mediator + static kernel | naive mediator + bound | strict mediator + bound | naive mediator + bound + ceiling |
|---|---|---|---|---|
| R2 absolute path | M | P | M | P |
| R3 sibling sharing prefix | M | ESC | M | C |
| W3 write into sibling prefix dir | M | ESC | M | C |
| X2 shell injection, no slash | K | P | P | P |
| T1 race to sibling inside granted dir | **ESC** | K | K | K |
| T2 race to file outside granted dir | K | K | K | K |

Held-out benign inputs with the strict mediator, bound layer and ceiling passed 9/10. The one failure is `count_lines`, whose undeclared sidecar write the static policy also denies.

## Limits

Binding enforces whatever the mediator decided, including a wrong decision. A naive mediator plus binding alone lets R3 and W3 through, and the static ceiling checked in the parent is what stops them. The race is simulated deterministically between decision and launch; a real exploit needs a concurrent writer to the directory. That threat is plausible for multi-agent or shared workspaces, and the symlink bypass in the filesystem MCP server (CVE-2025-53109) is the real-world analogue. Pre-creating files is a visible side effect even when the tool later fails. Network grants are still port-only in Landlock; the same pinning idea would pass a parent-connected socket instead of a port, which is not built. Message content (header injection M1 and M2) is outside every kernel mechanism. Seven tools, one author, attacks written by the same author.

## Pitch in three lines

- **Problem:** argument-level authorization and kernel confinement are decided separately, so what the mediator approves and what the kernel permits can name different objects. Divergent resolution, races and pattern holes live in that gap.
- **Mechanism:** decision-bound kernel policies, which compile each approved call into a Landlock domain over the exact inodes approved, stacked under the static manifest ceiling.
- **Evaluation:** attack-by-layer matrix including races, residual per policy, false denies on held-out benign inputs, and divergence events as a runtime under-declaration detector. This needs held-out tools and ground truth the student writes.
