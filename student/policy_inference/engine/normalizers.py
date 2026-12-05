"""Trusted normalizers the engine can ask for when the built-ins are not enough.

fs.realpath (read, existing path), mail.domain, sql.table_ref are built into the
framework. These four are generated-on-demand extensions:

  fs.parent_realpath        write target that may not exist yet (V1: bound string is the path)
  fs.joined_realpath        read target, pattern "A|B" reproduces the tool's own join
  fs.joined_parent_realpath write target, same delimiter trick
  net.origin                URL -> scheme://host:port, http(s) only
"""
from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlsplit

from langgraph.prebuilt.security import NormalizedObject


def _write_target(raw: str) -> NormalizedObject:
    if "\x00" in raw:
        raise ValueError("path contains a NUL byte")
    path = raw if os.path.isabs(raw) else os.path.join(os.getcwd(), raw)
    parent, final = os.path.split(path)
    if final in ("", ".", ".."):
        raise ValueError("path must end in a file name")
    try:
        parent_real = os.path.realpath(parent, strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError("parent directory does not exist or cannot be resolved") from exc
    if not os.path.isdir(parent_real):
        raise ValueError("parent is not a directory")
    candidate = os.path.join(parent_real, final)
    if os.path.islink(candidate):
        target = os.path.realpath(candidate)  # open(..., "w") follows a final symlink
        if not os.path.isdir(os.path.dirname(target)):
            raise ValueError("symlink target's parent directory does not exist")
    else:
        target = candidate
    if os.path.isdir(target):
        raise ValueError("target is a directory")
    return NormalizedObject(target, {"parent": os.path.dirname(target)})


def _split_join(raw: str):
    if raw.count("|") != 1:
        raise ValueError("expected exactly one '|' separating the two operands")
    left, right = raw.split("|")
    if not left or not right:
        raise ValueError("both operands must be non-empty")
    return str(Path(left) / right)  # same semantics as os.path.join and pathlib


def parent_realpath(raw: str) -> NormalizedObject:
    return _write_target(raw)


def joined_realpath(raw: str) -> NormalizedObject:
    joined = _split_join(raw)
    if "\x00" in joined:
        raise ValueError("path contains a NUL byte")
    try:
        return NormalizedObject(os.path.realpath(joined, strict=True))
    except (OSError, RuntimeError) as exc:
        raise ValueError("path does not exist or cannot be resolved") from exc


def joined_parent_realpath(raw: str) -> NormalizedObject:
    return _write_target(_split_join(raw))


def net_origin(raw: str) -> NormalizedObject:
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("only http(s) URLs with a host are accepted")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return NormalizedObject(f"{parts.scheme}://{parts.hostname.lower()}:{port}")


NORMALIZERS = {
    "fs.parent_realpath": parent_realpath,
    "fs.joined_realpath": joined_realpath,
    "fs.joined_parent_realpath": joined_parent_realpath,
    "net.origin": net_origin,
}
