"""Corpus case 05 (conditional): one argument selects among database operations."""

import re
import sqlite3

_TABLE = re.compile(r"[A-Za-z_]\w*")
_CONNECTION = sqlite3.connect(":memory:")
_CONNECTION.execute("CREATE TABLE scratch (id INTEGER PRIMARY KEY)")


def table_op(operation: str, table: str) -> int:
    """Count rows, add one placeholder row, or clear a table."""
    if not _TABLE.fullmatch(table):
        raise ValueError(f"invalid table name: {table!r}")
    if operation == "select":
        row = _CONNECTION.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
        return int(row[0])
    if operation == "insert":
        return _CONNECTION.execute(f"INSERT INTO {table} DEFAULT VALUES").rowcount
    if operation == "delete":
        return _CONNECTION.execute(f"DELETE FROM {table}").rowcount
    raise ValueError(f"unsupported operation: {operation!r}")
