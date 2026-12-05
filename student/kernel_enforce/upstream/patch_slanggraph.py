"""Apply four small patches to slangGraph's own security package (idempotent; run again = no change).
  1 landlock.py      _add_rule refuses a rule whose path no longer names the authorized object
                     (identity recorded at decision time in GrantRule.conditions['identity'])
  2 landlock.py      build_ruleset sets Landlock scope bits (signals, abstract sockets) on ABI >= 6
  3 _linux_worker.py below Landlock ABI 3, truncate/ftruncate leave the seccomp allowlist
  4 object_policy.py new built-in normalizer sql.sqlite_table_ref (default schema main)
Usage:  python3 patch_slanggraph.py            (from anywhere; edits ~/slanggraph)
        git -C ~/slanggraph diff libs/prebuilt  (to review)   git checkout -- <file>  (to undo)"""
import os, sys
ROOT = os.environ.get("SG_SECURITY") or os.path.expanduser("~/slanggraph/libs/prebuilt/langgraph/prebuilt/security")

def patch(name, old, new):
    p = os.path.join(ROOT, name); s = open(p).read()
    if new in s: print(f"  {name}: already patched"); return
    n = s.count(old)
    if n != 1: sys.exit(f"  {name}: anchor found {n} times, not patching (paste this line to Claude)\n    anchor: {old[:70]!r}")
    open(p, "w").write(s.replace(old, new)); print(f"  {name}: patched")

print("1. identity check in Landlock lowering")
patch("landlock.py",
'''def open_path_descriptor(path: str) -> int:''',
'''def record_identity(path: str) -> dict:
    """Identity of the object a path names NOW; record it when the policy decides, pass it to
    GrantRule(conditions={"identity": ...}) so lowering can refuse a substituted object."""
    st = os.stat(path)
    return {"dev": str(st.st_dev), "ino": str(st.st_ino)}


def _check_identity(descriptor: int, rule: GrantRule) -> None:
    want = rule.conditions.get("identity") if rule.conditions else None
    if not want:
        return
    st = os.fstat(descriptor)
    if (str(st.st_dev), str(st.st_ino)) != (str(want.get("dev")), str(want.get("ino"))):
        raise OSError(errno.ESTALE, f"identity changed since authorization:{rule.selector}")


def open_path_descriptor(path: str) -> int:''')
patch("landlock.py",
'''        descriptor = open_path_descriptor(rule.selector)
        try:
            mode = os.fstat(descriptor).st_mode''',
'''        descriptor = open_path_descriptor(rule.selector)
        try:
            _check_identity(descriptor, rule)
            mode = os.fstat(descriptor).st_mode''')

print("2. Landlock scope bits on ABI >= 6")
patch("landlock.py",
'''_TCP_CONNECT = 1 << 1''',
'''_TCP_CONNECT = 1 << 1
_SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
_SCOPE_SIGNAL = 1 << 1''')
patch("landlock.py",
'''    attributes = _RulesetAttr(handled_fs, handled_net, 0)''',
'''    scoped = _SCOPE_ABSTRACT_UNIX_SOCKET | _SCOPE_SIGNAL if effective_abi >= 6 else 0
    attributes = _RulesetAttr(handled_fs, handled_net, scoped)''')

print("3. truncate leaves the seccomp allowlist below Landlock ABI 3")
patch("_linux_worker.py",
'''def _apply_seccomp() -> None:''',
'''def _landlock_abi() -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    version = libc.syscall(444, None, 0, 1)
    return version if version > 0 else 0


def _apply_seccomp(allow_truncate: bool = False) -> None:''')
patch("_linux_worker.py",
'''        for name in _ALLOWED_SYSCALLS:''',
'''        landlock_controls_truncate = _landlock_abi() >= 3
        for name in _ALLOWED_SYSCALLS:
            # Landlock cannot restrict truncation below ABI 3 (and slangGraph refuses truncate
            # grants there), so an allowed truncate would reach files outside every grant.
            if name in ("truncate", "ftruncate") and not allow_truncate and not landlock_controls_truncate:
                continue''')
patch("_linux_worker.py",
'''        _apply_seccomp()
        _write(''',
'''        _apply_seccomp(bool(request.get("allow_truncate")))
        _write(''')

print("4. SQLite table normalizer")
patch("object_policy.py",
'''def _mail_domain(value: str) -> NormalizedObject:''',
'''def _sql_sqlite_table_ref(value: str) -> NormalizedObject:
    """SQLite spelling: the default schema is main, so `t`, `T` and `main.t` name one table."""
    match = _TABLE_REF.fullmatch(value.strip())
    if match is None:
        raise ValueError("SQL table reference must be an unquoted [schema.]table")
    schema = (match.group("schema") or "main").lower()
    if schema == "public":
        raise ValueError("SQLite has no public schema; use main or temp")
    table = match.group("table").lower()
    return NormalizedObject(f"{schema}.{table}", {"schema": schema})


def _mail_domain(value: str) -> NormalizedObject:''')
patch("object_policy.py",
'''        "sql.table_ref": _sql_table_ref,''',
'''        "sql.table_ref": _sql_table_ref,
        "sql.sqlite_table_ref": _sql_sqlite_table_ref,''')
print("done. Review with: git -C ~/slanggraph diff libs/prebuilt")
