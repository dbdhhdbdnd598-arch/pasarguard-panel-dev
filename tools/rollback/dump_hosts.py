"""Read the `hosts` rows (id, noise_settings) out of a mysqldump file without a database."""

from __future__ import annotations

import json
from pathlib import Path

_BACKSLASH = {
    "n": "\n",
    "t": "\t",
    "r": "\r",
    "0": "\0",
    "Z": "\x1a",
    "b": "\b",
    "'": "'",
    '"': '"',
    "\\": "\\",
    "%": "\\%",
    "_": "\\_",
}


def _split_rows(body: str) -> list[list[str]]:
    """Split the VALUES part of one INSERT into rows of top-level SQL literal tokens."""
    rows: list[list[str]] = []
    field: list[str] = []
    chars: list[str] = []
    in_string = False
    depth = 0
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        if in_string:
            if ch == "\\" and i + 1 < n:
                chars.append(ch)
                chars.append(body[i + 1])
                i += 2
                continue
            if ch == "'":
                if i + 1 < n and body[i + 1] == "'":
                    chars.append("''")
                    i += 2
                    continue
                in_string = False
            chars.append(ch)
        elif ch == "'":
            in_string = True
            chars.append(ch)
        elif ch == "(":
            depth += 1
            if depth == 1:
                chars, field = [], []
            else:
                chars.append(ch)
        elif ch == ")":
            depth -= 1
            if depth == 0:
                field.append("".join(chars))
                rows.append(field)
                chars, field = [], []
            else:
                chars.append(ch)
        elif ch == "," and depth == 1:
            field.append("".join(chars))
            chars = []
        elif depth >= 1:
            chars.append(ch)
        i += 1
    return rows


def _column_order(lines: list[str]) -> list[str]:
    columns: list[str] = []
    inside = False
    for line in lines:
        if not inside:
            if line.startswith("CREATE TABLE `hosts` "):
                inside = True
            continue
        if line.startswith(")"):
            break
        if line.startswith("  `"):
            columns.append(line.split("`")[1])
    return columns


def _statement_text(lines: list[str]) -> str | None:
    """The full text of the first INSERT INTO `hosts` statement (it may span many lines)."""
    start = next((i for i, line in enumerate(lines) if line.startswith("INSERT INTO `hosts` VALUES ")), None)
    if start is None:
        return None
    buffer: list[str] = []
    for line in lines[start:]:
        buffer.append(line)
        if line.rstrip().endswith(";\n") or line.rstrip().endswith(";"):
            break
    return "".join(buffer)


def noise_settings_by_host_id(dump: Path) -> dict[int, str | None]:
    """host id -> the SQL literal stored in noise_settings ("NULL" when the column was NULL)."""
    lines = dump.read_text(encoding="utf-8", errors="surrogateescape").splitlines(keepends=True)
    columns = _column_order(lines)
    if "noise_settings" not in columns:
        return {}
    position = columns.index("noise_settings")
    statement = _statement_text(lines)
    if statement is None:
        return {}
    body = statement[statement.index("VALUES ", 0) + len("VALUES ") :]
    out: dict[int, str | None] = {}
    for row in _split_rows(body):
        if len(row) != len(columns):
            raise ValueError(f"hosts row has {len(row)} values, table has {len(columns)} columns")
        out[int(row[0])] = None if row[position].strip().upper() == "NULL" else row[position].strip()
    return out


def as_json_text(literal: str) -> str:
    """Turn the SQL string literal into the JSON text it stores."""
    if literal.startswith("'") and literal.endswith("'"):
        literal = literal[1:-1]
    out: list[str] = []
    i = 0
    while i < len(literal):
        ch = literal[i]
        if ch == "\\" and i + 1 < len(literal):
            out.append(_BACKSLASH.get(literal[i + 1], literal[i + 1]))
            i += 2
            continue
        if ch == "'" and i + 1 < len(literal) and literal[i + 1] == "'":
            out.append("'")
            i += 2
            continue
        out.append(ch)
        i += 1
    text = "".join(out)
    json.loads(text)  # it must be valid JSON before it is ever written back
    return text
