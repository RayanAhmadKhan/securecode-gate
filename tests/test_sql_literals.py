"""SQL in the backend is fixed text; values are bound as parameters (CLAUDE.md coding rules).

1. Every execute/executemany/executescript call in backend/app passes either a string literal
   or a module-level constant that is one string literal. f-strings, "+", "%" and .format()
   fail here even when the pieces are constants, so new SQL can't be assembled at runtime.
2. Repositories repeat their column lists instead of splicing in a shared constant; these
   checks keep every copy identical and equal to the real table, so they can't drift apart.
"""
from __future__ import annotations

import ast
import re
import sqlite3
from pathlib import Path

import pytest

from backend.app.db import findings_repo, scans_repo, users_repo
from backend.app.db.connection import connect, init_db

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend" / "app"
EXECUTE = {"execute", "executemany", "executescript"}
# Reviewed exceptions: (file, call or variable, why it is still fixed text)
ALLOWED = {
    ("db/connection.py", "executescript"): "runs the committed schema.sql file",
    ("db/connection.py", "statement"): "loops over _SCAN_COLUMN_MIGRATIONS, a tuple of literal ALTER statements",
}


def _module_string_constants(tree: ast.Module) -> set[str]:
    names = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
    return names


def _violations(path: Path, base: Path = BACKEND) -> list[str]:
    rel = path.relative_to(base).as_posix()
    tree = ast.parse(path.read_text(encoding="utf-8"))
    constants = _module_string_constants(tree)
    found = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in EXECUTE):
            continue
        if not node.args:
            continue
        sql = node.args[0]
        if isinstance(sql, ast.Constant) and isinstance(sql.value, str):
            continue
        if isinstance(sql, ast.Name) and (sql.id in constants or (rel, sql.id) in ALLOWED):
            continue
        if (rel, node.func.attr) in ALLOWED and not isinstance(sql, ast.JoinedStr | ast.BinOp):
            continue
        found.append(f"{rel}:{node.lineno}: {ast.unparse(sql)[:80]}")
    return found


def test_backend_sql_is_never_built_at_runtime() -> None:
    files = sorted(BACKEND.rglob("*.py"))
    assert files
    assert [v for path in files for v in _violations(path)] == []


@pytest.mark.parametrize(
    "source",
    [
        'conn.execute(f"SELECT {COLS} FROM t")',
        'conn.execute("SELECT * FROM t WHERE id = " + x)',
        'conn.execute("SELECT %s FROM t" % cols)',
        'conn.execute("SELECT {} FROM t".format(cols))',
        "Q = 'SELECT ' + 'x'\nconn.execute(Q)",
    ],
    ids=["fstring", "concat", "percent", "format", "constant_built_with_plus"],
)
def test_the_checker_catches_built_sql(tmp_path, source) -> None:
    (tmp_path / "repo.py").write_text(source + "\n", encoding="utf-8")
    assert _violations(tmp_path / "repo.py", base=tmp_path) != []


# --- repeated column lists stay identical and complete ---------------------------------------


def select_list(sql: str) -> list[str]:
    match = re.match(r"SELECT (.*?) FROM ", sql, re.S)
    assert match, sql
    return [item.strip() for item in match.group(1).split(",")]


def table_columns(conn: sqlite3.Connection, table: str) -> list[str]:
    return [row["name"] for row in conn.execute("SELECT name FROM pragma_table_info(?)", (table,))]


@pytest.fixture(scope="module")
def schema(tmp_path_factory) -> sqlite3.Connection:
    path = tmp_path_factory.mktemp("schema") / "schema.db"
    init_db(path)
    conn = connect(path)
    yield conn
    conn.close()


def test_users_queries_select_every_column(schema) -> None:
    by_id, by_name = select_list(users_repo._GET_BY_ID), select_list(users_repo._GET_BY_USERNAME)
    assert by_id == by_name
    assert by_id == table_columns(schema, "users")


def test_scans_queries_select_every_column(schema) -> None:
    get, listing = select_list(scans_repo._GET), select_list(scans_repo._LIST)
    assert get == listing
    assert get == table_columns(schema, "scans")


def test_findings_queries_select_every_column_and_the_same_join(schema) -> None:
    def head(sql: str) -> str:
        return sql.split("WHERE", 1)[0]

    assert head(findings_repo._GET) == head(findings_repo._LIST_FOR_SCAN)
    own = [c.removeprefix("f.").strip('"') for c in select_list(findings_repo._GET) if c.startswith("f.")]
    assert own == table_columns(schema, "findings")
