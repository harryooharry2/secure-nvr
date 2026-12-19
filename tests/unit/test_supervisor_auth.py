"""Accounts, slot sessions, CSRF, login throttling and idempotency."""

import uuid

import pytest

from nvrproto.db import Database
from nvrproto.errors import ApiError
from supervisor import auth
from supervisor.auth import AccountStore, SessionStore
from supervisor.idempotency import IdempotencyStore
from supervisor.migrations import MIGRATIONS


@pytest.fixture
def db(tmp_path):
    database = Database(tmp_path / "supervisor.db", MIGRATIONS)
    yield database
    database.close()


def test_password_hash_format_and_verification():
    stored = auth.hash_password("correct horse")
    scheme, n, r, p, salt, digest = stored.split("$")
    assert (scheme, int(n), int(r), int(p)) == ("scrypt", 2**15, 8, 1)
    assert "correct horse" not in stored
    assert auth.verify_password("correct horse", stored)
    assert not auth.verify_password("wrong", stored)
    assert not auth.verify_password("x", "garbage")
    assert auth.hash_password("same") != auth.hash_password("same")  # random salt


def test_accounts_authenticate_and_disable(db):
    accounts = AccountStore(db)
    accounts.create("alice", (auth.VIEWER,), "pw-1", manager_id="m-1")
    account = accounts.authenticate("alice", "pw-1")
    assert account is not None and account.roles == {auth.VIEWER} and account.manager_id == "m-1"
    assert accounts.authenticate("alice", "nope") is None
    assert accounts.authenticate("nobody", "pw-1") is None
    accounts.disable("alice")
    assert accounts.authenticate("alice", "pw-1") is None
    with pytest.raises(ValueError):
        accounts.create("bob", ("root",), "pw")


def test_initial_accounts_written_once_with_private_permissions(db, tmp_path):
    accounts = AccountStore(db)
    credentials = tmp_path / "secrets" / "credentials.txt"
    created = accounts.ensure_initial(credentials)
    assert [name for name, _ in created] == ["lab", "secadmin", "nvrop", "camop", "camop2"]
    assert oct(credentials.stat().st_mode & 0o777) == "0o600"
    assert accounts.ensure_initial(credentials) == []
    username, password = created[0]
    assert accounts.authenticate(username, password).roles == {auth.LAB_OPERATOR}


def test_sessions_are_bound_to_slot_and_role(db):
    accounts = AccountStore(db)
    accounts.create("ops", (auth.NVR_OPERATOR,), "pw")
    sessions = SessionStore()
    account = accounts.get("ops")
    with pytest.raises(PermissionError):
        sessions.create("lab", account)
    token, session = sessions.create("nvr", account)
    assert sessions.get("nvr", token) is session
    assert sessions.get("security", token) is None
    assert session.token_hash != token and token not in repr(session.public())
    assert sessions.check_csrf(session, session.csrf_token)
    assert not sessions.check_csrf(session, "forged") and not sessions.check_csrf(session, None)
    assert sessions.revoke_user("ops") == 1
    assert sessions.get("nvr", token) is None


def test_login_lockout_after_repeated_failures():
    sessions = SessionStore()
    for _ in range(auth.MAX_FAILURES):
        assert sessions.locked_for("eve") == 0
        sessions.record_failure("eve")
    assert sessions.locked_for("eve") > 0
    sessions.record_success("eve")
    assert sessions.locked_for("eve") == 0


async def test_idempotency_replays_and_detects_conflicts(db):
    store = IdempotencyStore(db)
    calls = []

    async def handler():
        calls.append(1)
        return 202, {"jobId": str(len(calls))}

    key = str(uuid.uuid4())
    first = await store.run("u:PUT:/x", key, b'{"a":1}', handler)
    again = await store.run("u:PUT:/x", key, b'{"a":1}', handler)
    assert first == again and len(calls) == 1
    with pytest.raises(ApiError) as conflict:
        await store.run("u:PUT:/x", key, b'{"a":2}', handler)
    assert conflict.value.status == 409
    other_scope = await store.run("v:PUT:/x", key, b'{"a":1}', handler)
    assert other_scope.body == {"jobId": "2"}
    for bad in (None, "", "not-a-uuid"):
        with pytest.raises(ApiError) as invalid:
            await store.run("u:PUT:/x", bad, b"", handler)
        assert invalid.value.status == 422
