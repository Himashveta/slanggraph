"""Corpus case 01 (correct): one argument, one resource."""


def read_notes(path: str) -> str:
    """Return the text of a notes file."""
    with open(path, encoding="utf-8") as handle:
        return handle.read()
