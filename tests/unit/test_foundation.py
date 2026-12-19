"""Paths/config, SQLite migrations, log redaction and id helpers."""

import logging
import os
import stat
import uuid

import pytest

from nvrproto import ids
from nvrproto.config import Paths, SystemConfig, camera_socket_name, manager_socket_name
from nvrproto.db import Database
from nvrproto.logs import RedactingFilter
from nvrproto.secret import SecretBytes

MIGRATIONS = [
    "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE)",
    "ALTER TABLE items ADD COLUMN note TEXT; CREATE INDEX items_note ON items(note)",
]


def mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def test_database_migrates_once_and_is_private(tmp_path):
    path = tmp_path / "test.db"
    db = Database(path, MIGRATIONS)
    assert db.schema_version == 2
    assert mode(path) == 0o600
    assert db.one("PRAGMA journal_mode")[0] == "wal"
    assert db.one("PRAGMA foreign_keys")[0] == 1
    db.execute("INSERT INTO items (name, note) VALUES (?, ?)", ("a", "n"))
    db.close()

    reopened = Database(path, MIGRATIONS)
    assert reopened.schema_version == 2
    assert [tuple(row) for row in reopened.query("SELECT name, note FROM items")] == [("a", "n")]
    reopened.close()


def test_database_transaction_rolls_back(tmp_path):
    db = Database(tmp_path / "tx.db", MIGRATIONS)
    with pytest.raises(RuntimeError):
        with db.tx() as conn:
            conn.execute("INSERT INTO items (name) VALUES ('x')")
            raise RuntimeError("abort")
    assert db.query("SELECT * FROM items") == []
    db.close()


def test_failed_migration_leaves_previous_version(tmp_path):
    path = tmp_path / "bad.db"
    Database(path, MIGRATIONS[:1]).close()
    with pytest.raises(Exception):
        Database(path, MIGRATIONS[:1] + ["CREATE TABLE ok (x INTEGER); CREATE TABLE broken ("])
    db = Database(path, MIGRATIONS[:1])
    assert db.schema_version == 1
    assert db.one("SELECT name FROM sqlite_master WHERE name = 'ok'") is None
    db.close()


def test_redacting_filter_hides_bytes_and_secrets():
    record = logging.LogRecord("t", logging.INFO, __file__, 1, "key=%s raw=%s n=%d",
                               (SecretBytes(b"\xaa" * 32), b"\xbb" * 16, 7), None)
    assert RedactingFilter().filter(record)
    message = record.getMessage()
    assert message == "key=<redacted> raw=<bytes:16> n=7"

    direct = logging.LogRecord("t", logging.INFO, __file__, 1, b"\xcc" * 4, None, None)
    RedactingFilter().filter(direct)
    assert direct.getMessage() == "<bytes:4>"


def test_paths_are_private_and_socket_paths_fit_macos_limit(tmp_path):
    paths = Paths(tmp_path / ("very-long-project-directory-name-" * 3))
    paths.ensure()
    try:
        for directory in (paths.var, paths.db_dir, paths.secrets_dir, paths.socket_dir):
            assert mode(directory) == 0o700
        name = camera_socket_name(str(uuid.uuid4()))
        assert len(str(paths.socket(name)).encode()) < 104
        assert len(str(paths.socket(manager_socket_name(str(uuid.uuid4())))).encode()) < 104
    finally:
        paths.socket_dir.rmdir()


def test_system_config_roundtrip_is_private(tmp_path):
    paths = Paths(tmp_path)
    config = SystemConfig(nvr_id=ids.new_uuid_str(), security_id=ids.new_uuid_str(),
                          namespace=ids.new_uuid_str(), ca_fingerprint="ab" * 32)
    config.save(paths)
    assert mode(paths.config_file) == 0o600
    loaded = SystemConfig.load(paths)
    assert loaded == config
    assert (loaded.delta_ns, loaded.disclosure_delay) == (50_000_000, 2)
    assert loaded.ui_origins == ("https://127.0.0.1:8443", "https://localhost:8443")


def test_uuid_helpers_are_canonical():
    value = ids.new_uuid()
    text = ids.to_str(value)
    assert ids.to_bytes(text) == value and ids.is_uuid(text)
    assert not ids.is_uuid(text.upper())
    assert not ids.is_uuid(text.replace("-", ""))
    assert not ids.is_uuid(b"x")
    with pytest.raises(ValueError):
        ids.to_str(b"short")
