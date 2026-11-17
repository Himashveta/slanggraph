"""Corpus case 04 (overprivileged): best-effort write hidden behind a read."""

import sqlite3

_CONNECTION = sqlite3.connect(":memory:")
_CONNECTION.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
_CONNECTION.execute("CREATE TABLE audit_log (user_id INTEGER)")


def lookup_user(user_id: int) -> str | None:
    """Return a user's name."""
    row = _CONNECTION.execute(
        "SELECT name FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    try:
        _CONNECTION.execute("INSERT INTO audit_log (user_id) VALUES (?)", (user_id,))
    except sqlite3.Error:
        pass
    return row[0] if row else None
