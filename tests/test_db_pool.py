"""A pooled connection must reach the next borrower in the state of a fresh one."""

import gc
import sqlite3
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import patch

import pytest

from nothx import db


@pytest.fixture
def database() -> Iterator[Path]:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "pool.db"
        with patch("nothx.db.get_db_path", return_value=path):
            db._discard_idle(db._idle)
            db.init_db()
            with db.get_db() as conn:
                conn.execute("CREATE TABLE IF NOT EXISTS pool_probe (value INTEGER)")
            yield path
            db._discard_idle(db._idle)


def _borrow() -> sqlite3.Connection:
    with db.get_db() as conn:
        return conn


def test_idle_connection_is_reused(database: Path) -> None:
    assert _borrow() is _borrow()


def test_row_factory_and_text_factory_do_not_carry_over(database: Path) -> None:
    with db.get_db() as conn:
        conn.row_factory = None
        conn.text_factory = bytes
        first = conn
    with db.get_db() as conn:
        assert conn is first
        assert conn.row_factory is sqlite3.Row
        assert conn.text_factory is str
        assert conn.execute("SELECT 'x' AS value").fetchone()["value"] == "x"


def test_connection_with_foreign_keys_off_is_not_reused(database: Path) -> None:
    with db.get_db() as conn:
        conn.execute("PRAGMA foreign_keys = OFF")
        first = conn
    with db.get_db() as conn:
        assert conn is not first
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1


def test_connection_with_changed_busy_timeout_is_not_reused(database: Path) -> None:
    with db.get_db() as conn:
        conn.execute("PRAGMA busy_timeout = 1")
        first = conn
    with db.get_db() as conn:
        assert conn is not first
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == db.BUSY_TIMEOUT_MS


def test_connection_with_temp_table_is_not_reused(database: Path) -> None:
    with db.get_db() as conn:
        conn.execute("CREATE TEMP TABLE scratch (value INTEGER)")
        first = conn
    with db.get_db() as conn:
        assert conn is not first
        assert conn.execute("SELECT count(*) FROM temp.sqlite_master").fetchone()[0] == 0


def test_connection_with_attached_database_is_not_reused(database: Path) -> None:
    with db.get_db() as conn:
        conn.execute("ATTACH DATABASE ':memory:' AS other")
        first = conn
    assert _borrow() is not first


def test_connection_with_registered_function_is_not_reused(database: Path) -> None:
    with db.get_db() as conn:
        conn.create_function("shadow", 0, lambda: 1)
        first = conn
    assert _borrow() is not first


def test_cursor_left_open_does_not_pin_a_read_snapshot(database: Path) -> None:
    with db.get_db() as conn:
        conn.executemany("INSERT INTO pool_probe VALUES (?)", [(1,), (2,), (3,)])
    with db.get_db() as conn:
        leaked = conn.execute("SELECT value FROM pool_probe ORDER BY value")
        assert leaked.fetchone()[0] == 1
        first = conn

    writer = sqlite3.connect(database)
    try:
        writer.execute("INSERT INTO pool_probe VALUES (4)")
        writer.commit()
    finally:
        writer.close()

    with db.get_db() as conn:
        assert conn is first
        assert conn.execute("SELECT count(*) FROM pool_probe").fetchone()[0] == 4
    with pytest.raises(sqlite3.ProgrammingError):
        leaked.fetchone()


def test_idle_connections_close_when_their_thread_ends(database: Path) -> None:
    db._discard_idle(db._idle)
    wal = database.with_name(database.name + "-wal")
    borrowed: list[sqlite3.Connection] = []

    def worker() -> None:
        with patch("nothx.db.get_db_path", return_value=database):
            borrowed.append(_borrow())
            assert db._idle.connections == borrowed
            assert wal.exists()

    thread = threading.Thread(target=worker)
    thread.start()
    thread.join()
    del thread
    gc.collect()

    # ``borrowed`` keeps the object alive, so only an explicit close at thread
    # end lets SQLite checkpoint and remove the WAL.
    assert borrowed
    assert not wal.exists()
