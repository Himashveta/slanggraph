"""Fixes for policy-layer / kernel-layer disagreement.
  plan_channels(abi, ruleset_scoped) -> how each channel the policy cannot name gets closed on THIS kernel
  honest_support(open_channels)       -> the receipt level the enforcement actually earned
Landlock closes truncate from ABI 3 and signals/abstract sockets from ABI 6 (only if the ruleset sets its
scope bits); file metadata (chmod/chown/utime/xattr) is never covered by Landlock, so it always needs seccomp."""
CHANNELS = {               # channel: (Landlock can close it from ABI n, needs ruleset scope bits)
    "truncate":      (3, False),
    "signal":        (6, True),
    "unix_abstract": (6, True),
    "metadata":      (None, False),
}

def plan_channels(abi, ruleset_scoped=False):
    plan = {}
    for ch, (min_abi, needs_scope) in CHANNELS.items():
        by_landlock = min_abi is not None and abi >= min_abi and (ruleset_scoped or not needs_scope)
        plan[ch] = "landlock" if by_landlock else "seccomp"
    return plan

def seccomp_kwargs(plan):
    chans = tuple(c for c in ("truncate", "metadata", "signal") if plan.get(c) == "seccomp")
    return dict(deny_exec=True, deny_inet_sockets=True, deny_ptrace=True, deny_channels=chans,
                deny_unix_sockets=plan.get("unix_abstract") == "seccomp")

def honest_support(open_channels):
    return "EXACT" if not open_channels else f"TIGHTENED (open: {', '.join(sorted(open_channels))})"
