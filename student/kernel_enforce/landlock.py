"""Thin ctypes wrappers for Landlock (filesystem + TCP net) and a tiny seccomp-BPF builder.

Nothing here knows about manifests. It only turns an explicit rule list into kernel state.
Applied to the *calling process*, irreversibly (restrict_self / seccomp filter).
"""
import ctypes, os, struct, platform

_libc = ctypes.CDLL(None, use_errno=True)
SYS_landlock_create_ruleset, SYS_landlock_add_rule, SYS_landlock_restrict_self = 444, 445, 446

# --- Landlock access bits (linux/landlock.h) ---
FS = dict(EXECUTE=1<<0, WRITE_FILE=1<<1, READ_FILE=1<<2, READ_DIR=1<<3, REMOVE_DIR=1<<4,
          REMOVE_FILE=1<<5, MAKE_CHAR=1<<6, MAKE_DIR=1<<7, MAKE_REG=1<<8, MAKE_SOCK=1<<9,
          MAKE_FIFO=1<<10, MAKE_BLOCK=1<<11, MAKE_SYM=1<<12, REFER=1<<13, TRUNCATE=1<<14,
          IOCTL_DEV=1<<15)
FS_MIN_ABI = dict(REFER=2, TRUNCATE=3, IOCTL_DEV=5)          # everything else is ABI 1
NET = dict(BIND_TCP=1<<0, CONNECT_TCP=1<<1)                  # ABI 4
SCOPE = dict(ABSTRACT_UNIX_SOCKET=1<<0, SIGNAL=1<<1)         # ABI 6
# bits that make sense on a regular file (not a directory) rule
FS_FILE_OK = FS["EXECUTE"] | FS["WRITE_FILE"] | FS["READ_FILE"] | FS["TRUNCATE"] | FS["IOCTL_DEV"]


def abi():
    r = _libc.syscall(SYS_landlock_create_ruleset, None, 0, 1)   # LANDLOCK_CREATE_RULESET_VERSION
    return r if r > 0 else 0


def fs_mask(names, v=None):
    v = abi() if v is None else v
    m = 0
    for n in names:
        if FS_MIN_ABI.get(n, 1) <= v:
            m |= FS[n]
    return m


def all_fs(v=None):
    return fs_mask(FS, v)


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64),
                ("scoped", ctypes.c_uint64)]


class _PathBeneath(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


class _NetPort(ctypes.Structure):
    _fields_ = [("allowed_access", ctypes.c_uint64), ("port", ctypes.c_uint64)]


def _check(r, what):
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, f"{what}: {os.strerror(e)}")
    return r


def apply_landlock(fs_rules, net_connect_ports=(), net_bind_ports=()):
    """fs_rules: list of (path, [FS names]).  Everything not listed is denied.
    Returns a dict describing what was actually applied (for reporting)."""
    v = abi()
    if v == 0:
        raise OSError("Landlock not available")
    attr = _RulesetAttr(handled_access_fs=all_fs(v),
                        handled_access_net=(NET["BIND_TCP"] | NET["CONNECT_TCP"]) if v >= 4 else 0,
                        scoped=(SCOPE["ABSTRACT_UNIX_SOCKET"] | SCOPE["SIGNAL"]) if v >= 6 else 0)
    size = 24 if v >= 6 else 16 if v >= 4 else 8
    fd = _check(_libc.syscall(SYS_landlock_create_ruleset, ctypes.byref(attr), size, 0), "create_ruleset")
    skipped = []
    try:
        for path, names in fs_rules:
            inherited = isinstance(path, str) and path.startswith("fd:")
            try:
                pfd = int(path[3:]) if inherited else os.open(path, os.O_PATH | os.O_CLOEXEC)
            except OSError as e:
                skipped.append((path, e.strerror)); continue
            try:
                acc = fs_mask(names, v)
                import stat as _st
                if not _st.S_ISDIR(os.fstat(pfd).st_mode):
                    acc &= FS_FILE_OK
                if acc == 0:
                    continue
                pb = _PathBeneath(acc, pfd)
                _check(_libc.syscall(SYS_landlock_add_rule, fd, 1, ctypes.byref(pb), 0), f"add_rule {path}")
            finally:
                if not inherited: os.close(pfd)
        if v >= 4:
            for p in net_connect_ports:
                _check(_libc.syscall(SYS_landlock_add_rule, fd, 2, ctypes.byref(_NetPort(NET["CONNECT_TCP"], p)), 0), "add_rule net")
            for p in net_bind_ports:
                _check(_libc.syscall(SYS_landlock_add_rule, fd, 2, ctypes.byref(_NetPort(NET["BIND_TCP"], p)), 0), "add_rule net")
        _check(_libc.prctl(38, 1, 0, 0, 0), "no_new_privs")
        _check(_libc.syscall(SYS_landlock_restrict_self, fd, 0), "restrict_self")
    finally:
        os.close(fd)
    return dict(abi=v, net_enforced=v >= 4, skipped=skipped)


# ---------------- seccomp (classic BPF) ----------------
_ARCH = {"x86_64": (0xC000003E, dict(execve=59, execveat=322, socket=41, ptrace=101)),
         "aarch64": (0xC00000B7, dict(execve=221, execveat=281, socket=198, ptrace=117))}
AF_UNIX = 1


# Syscalls behind authority channels the policy language has no name for (Landlock leaves some open on
# every ABI: metadata; others only on old ABIs: truncate < 3, signals/abstract sockets < 6).
_CHANNELS = {
 "x86_64": dict(truncate=[76, 77], metadata=[90, 91, 268, 452, 92, 93, 94, 260, 132, 235, 280, 261, 188, 189, 190, 197, 198, 199],
                signal=[62, 200, 234, 129, 297], unix_socket=[]),
 "aarch64": dict(truncate=[45, 46], metadata=[52, 53, 452, 55, 54, 88, 5, 6, 7, 14, 15, 16],
                 signal=[129, 130, 131, 240, 138], unix_socket=[]),
}

def apply_seccomp(deny_exec=True, deny_inet_sockets=True, deny_ptrace=True, deny_channels=(), deny_unix_sockets=False):
    """Deny execve/execveat, ptrace, and socket(domain != AF_UNIX). EPERM (not kill) so tools fail visibly.
    deny_channels: any of 'truncate', 'metadata', 'signal' (see _CHANNELS); deny_unix_sockets: also refuse AF_UNIX."""
    m = platform.machine()
    if m not in _ARCH:
        raise OSError(f"seccomp table missing for {m}")
    audit_arch, nr = _ARCH[m]
    EPERM = 1
    ALLOW, DENY = 0x7FFF0000, 0x00050000 | EPERM
    LD, JEQ, RET = 0x20, 0x15, 0x06         # BPF_LD|W|ABS, BPF_JMP|JEQ|K, BPF_RET|K
    prog = []                                # (code, jt_label, jf_label, k)  labels resolved below
    labels = {}

    def emit(code, k=0, jt=None, jf=None): prog.append([code, jt, jf, k])
    def label(name): labels[name] = len(prog)

    emit(LD, 4)                              # seccomp_data.arch
    emit(JEQ, audit_arch, jt="nr", jf="deny")
    label("nr"); emit(LD, 0)                 # seccomp_data.nr
    denied = []
    if deny_exec: denied += [nr["execve"], nr["execveat"]]
    if deny_ptrace: denied += [nr["ptrace"]]
    for ch in deny_channels: denied += _CHANNELS[m][ch]
    for n in denied:
        emit(JEQ, n, jt="deny", jf=None)
    if deny_unix_sockets:
        emit(JEQ, nr["socket"], jt="deny", jf=None)
    elif deny_inet_sockets:
        emit(JEQ, nr["socket"], jt="sock", jf=None)
    emit(RET, ALLOW)
    if deny_inet_sockets and not deny_unix_sockets:
        label("sock"); emit(LD, 16)          # args[0] low 32 bits = domain
        emit(JEQ, AF_UNIX, jt="allow", jf="deny")
    label("allow"); emit(RET, ALLOW)
    label("deny"); emit(RET, DENY)
    insns = b""
    for i, (code, jt, jf, k) in enumerate(prog):
        jt_off = (labels[jt] - i - 1) if jt else 0
        jf_off = (labels[jf] - i - 1) if jf else 0
        assert 0 <= jt_off < 256 and 0 <= jf_off < 256
        insns += struct.pack("HBBI", code, jt_off, jf_off, k)
    buf = ctypes.create_string_buffer(insns, len(insns))
    class _Prog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
    fprog = _Prog(len(prog), ctypes.cast(buf, ctypes.c_void_p))
    _check(_libc.prctl(38, 1, 0, 0, 0), "no_new_privs")
    _check(_libc.prctl(22, 2, ctypes.byref(fprog)), "seccomp")
    return dict(denied_syscalls=sorted(denied), inet_sockets_denied=deny_inet_sockets, unix_sockets_denied=deny_unix_sockets)
