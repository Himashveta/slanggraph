"""Custom normalizers for authorizing a write to a file that may not exist yet."""
import os
from pathlib import Path

from langgraph.prebuilt.security import NormalizedObject


def _canonical_write_target(raw: str) -> NormalizedObject:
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
        # open(..., "w") follows a final symlink, so the real target is the
        # resource. A dangling link would be created at its target.
        target = os.path.realpath(candidate)
        if not os.path.isdir(os.path.dirname(target)):
            raise ValueError("symlink target's parent directory does not exist")
    else:
        target = candidate
    if os.path.isdir(target):
        raise ValueError("target is a directory")
    return NormalizedObject(target, {"parent": os.path.dirname(target)})


def parent_realpath(raw: str) -> NormalizedObject:
    """V1: the bound string is already the full path (pattern `@{base}/@{name}`)."""
    return _canonical_write_target(raw)


def joined_parent_realpath(raw: str) -> NormalizedObject:
    """V2: the pattern is `@{base}|@{name}`; reproduce the tool's own join."""
    if raw.count("|") != 1:
        raise ValueError("expected exactly one '|' separating base and name")
    base, name = raw.split("|")
    if not base or not name:
        raise ValueError("base and name must both be non-empty")
    return _canonical_write_target(str(Path(base) / name))  # same rule as the tool
