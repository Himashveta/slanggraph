"""Decision-bound kernel policy (per call).
The mediator resolves each argument to ONE concrete object and the trusted parent pins that object
(O_PATH fd, opened at decision time).  The child gets a Landlock layer naming exactly those inodes,
stacked under the static manifest ceiling.  Result: the tool body can only touch what was approved,
and any place where the tool resolves an argument differently from the mediator becomes a kernel
denial (a logged *divergence*), not an escape.  Also closes check-to-use races on the path."""
import os, re, sys, json, subprocess
import policy as P

def resolve(g, kwargs, mode):
    a = g.args()[0] if g.args() else None
    if a is None: return g.pattern
    if a not in kwargs: return None
    lit = P._lit_prefix(g); v = str(kwargs[a])
    try: return os.path.realpath(g.pattern.replace("@{%s}" % a, v) if mode == "naive" else os.path.join(lit, v))
    except OSError: return None

PIN_BITS = {"read": ["READ_FILE"], "append": ["WRITE_FILE"], "write": ["WRITE_FILE", "TRUNCATE"],
            "create": ["WRITE_FILE", "TRUNCATE"]}           # create: parent pre-creates, child only writes

def _inside(path, root):
    root = os.path.realpath(root)
    return path == root or path.startswith(root.rstrip("/") + "/")

def _canonical(fd):
    return os.readlink(f"/proc/self/fd/{fd}")

def instantiate(tool, grants, kwargs, mode, ceiling=None, acl=None):
    """-> (allowed, stage, reason, layer, fds).  stage in {'M' mediator, 'C' ceiling check, 'P' pin failed}.
    ceiling: the static Policy; the parent refuses to create/pin anything outside it (no side effect first)."""
    ok, why = P.mediate(grants, kwargs, mode)
    if not ok: return False, "M", why, None, []
    layer, fds, pins = dict(fs=[], net_connect=[]), [], []
    for g in grants:
        if g.cls == "fs":
            rp = resolve(g, kwargs, mode)
            if ceiling is not None and rp and not any(_inside(rp, p) for p, _, o in ceiling.fs if o == g.pattern):
                for fd in fds: os.close(fd)
                return False, "C", f"{rp} outside static ceiling", None, []
            try:
                if g.op == "create":
                    os.close(os.open(rp, os.O_WRONLY | os.O_CREAT, 0o644))   # trusted parent creates the object
                fd = os.open(rp, os.O_PATH | os.O_CLOEXEC)
            except (OSError, TypeError) as e:
                for fd in fds: os.close(fd)
                return False, "P", f"unresolvable object {rp}: {e}", None, []
            canon = _canonical(fd)                    # the object actually pinned, after any concurrent swap
            if acl is not None and canon not in acl:  # object-level policy (Cedar-style) decided on the PINNED object
                os.close(fd); [os.close(x) for x in fds]
                return False, "M", f"acl: {canon} not permitted", None, []
            if ceiling is not None and not any(_inside(canon, p) for p, _, o in ceiling.fs if o == g.pattern):
                os.close(fd); [os.close(x) for x in fds]
                return False, "C", f"pinned {canon} outside static ceiling", None, []
            os.set_inheritable(fd, True); fds.append(fd); pins.append(canon)
            bits = list(PIN_BITS[g.op])
            if g.op == "read" and os.path.isdir(canon): bits.append("READ_DIR")   # pinned directory: allow listing it
            layer["fs"].append([f"fd:{fd}", bits])
        elif g.cls == "exec":
            layer["fs"].append([g.pattern, ["EXECUTE", "READ_FILE"]])
        elif g.cls == "net":                       # pin the destination: parent connects, child gets the socket only
            from urllib.parse import urlparse
            import socket as _s
            u = urlparse(kwargs["url"])
            sock = _s.create_connection((u.hostname, u.port), timeout=2); sock.setblocking(True)   # dup shares O_NONBLOCK
            fd = os.dup(sock.fileno()); sock.close(); os.set_inheritable(fd, True); fds.append(fd)
            layer["pinned_sock"] = (fd, [u.hostname, u.port])
    if any(g.cls == "exec" for g in grants): layer["fs"] += [[a, b] for a, b in P.BASELINE_EXEC]
    layer["pins"] = pins
    return True, "", "", layer, fds

def stacked(static_policy, layer, ceiling=True):
    r = static_policy.to_runner()
    return dict(stack=([dict(fs=r["fs"], net_connect=r["net_connect"])] if ceiling else []) +
                [dict(fs=layer["fs"], net_connect=layer["net_connect"])], seccomp=r["seccomp"])
