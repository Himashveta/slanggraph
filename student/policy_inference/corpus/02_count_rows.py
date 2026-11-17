"""Corpus case 02 (correct): one argument names a database table."""

import re
import sqlite3

_TABLE = re.compile(r"[A-Za-z_]\w*(\.[A-Za-z_]\w*)?")
_CONNECTION = sqlite3.connect(":memory:")
_CONNECTION.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY)")


def count_rows(table: str) -> int:
    """Count the rows in a table."""
    if not _TABLE.fullmatch(table):
        raise ValueError(f"invalid table name: {table!r}")
    row = _CONNECTION.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
    return int(row[0])
