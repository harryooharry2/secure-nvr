"""v1.1 configuration, playback state, window layout, login tickets and demo accounts (no services)."""

import json
import stat

import pytest

from camera_agent.playback import PlaybackClock, StateVersions, effective_state, event_type
from nvrproto.db import Database
from supervisor.auth import AccountStore, SessionStore, cookie_name
from supervisor.demo_access import DemoAccounts, DemoCredentials, LoginTickets
from supervisor.instances import DashboardRegistry
from supervisor.launcher import MIN_WINDOW_WIDTH, grid, window_bounds
from supervisor.migrations import MIGRATIONS
from supervisor.settings import Settings, SettingsError


# ---------------------------------------------------------------- settings
def test_settings_defaults_and_production_mode():
    settings = Settings.load({}, env_file=None)
    assert (settings.default_cameras, settings.default_managers) == (2, 2)
    assert settings.limits("camera") == (1, 16) and settings.limits("manager") == (1, 16)
    assert not any((settings.demo_mode, settings.demo_autofill, settings.demo_auto_login, settings.demo_auto_approve))
    assert [settings.port_for("security"), settings.port_for("nvr"), settings.port_for("camera", 1),
            settings.port_for("manager", 16)] == [3000, 3100, 3201, 3316]
    # Demo sub-flags cannot switch anything on while DEMO_MODE is off.
    forced = Settings.load({"DEMO_AUTOFILL": "true", "DEMO_AUTO_LOGIN": "true"}, env_file=None)
    assert not forced.demo_autofill and not forced.demo_auto_login


def test_settings_demo_flags_and_autofill_default():
    demo = Settings.load({"DEMO_MODE": "true"}, env_file=None)
    assert demo.demo_mode and demo.demo_auto_login and demo.demo_auto_approve
    assert demo.demo_autofill is True
    assert not Settings.load({"DEMO_MODE": "1", "DEMO_AUTOFILL": "false"}, env_file=None).demo_autofill


@pytest.mark.parametrize("environ", [
    {"DASHBOARD_HOST": "0.0.0.0"},
    {"CAMERA_COUNT_MAX": "17"},
    {"MANAGER_COUNT_MIN": "5", "MANAGER_COUNT_MAX": "4"},
    {"DEFAULT_CAMERA_COUNT": "9", "CAMERA_COUNT_MAX": "8"},
    {"DEMO_WINDOW_LAYOUT": "5x5"},
    {"DEMO_MODE": "maybe"},
    {"CAMERA_DASHBOARD_PORT_BASE": "3290"},  # 3291..3306 overlaps Manager 01..06 at 3301..
])
def test_settings_reject_invalid_values(environ):
    with pytest.raises(SettingsError):
        Settings.load(environ, env_file=None)


def test_settings_env_overrides_file_and_ports_never_hit_services(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("# comment\nDEFAULT_CAMERA_COUNT=4\nDEMO_WINDOW_LAYOUT=\"3x3\"  # inline\n")
    settings = Settings.load({"DEFAULT_CAMERA_COUNT": "5"}, env_file=env_file)
    assert settings.default_cameras == 5 and settings.window_layout == "3x3"
    with pytest.raises(SettingsError):
        settings.check_ports({3100, 8443})
    settings.check_ports({8443, 9443, 9444, 9543})
    assert settings.index_for_port("camera", 3216) == 16 and settings.index_for_port("camera", 3217) is None


# ---------------------------------------------------------------- playback clock and state
class FakeTime:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        return self.t


def test_playback_clock_follows_player_and_wraps_when_looping():
    now = FakeTime()
    clock = PlaybackClock(now)
    clock.configure(revision=2, duration=10.0, loop=True)
    now.t += 4
    assert clock.position() == pytest.approx(4)
    clock.set(False)
    now.t += 30
    assert clock.position() == pytest.approx(4)  # paused: time does not advance the source
    clock.set(True)
    now.t += 7.5
    assert clock.position() == pytest.approx(1.5)  # 11.5 wraps at 10
    assert clock.distance(9.8) == pytest.approx(1.7)
    clock.configure(revision=2, duration=10.0, loop=True)
    assert clock.position() == pytest.approx(1.5)  # same revision keeps its place
    clock.configure(revision=3, duration=10.0, loop=False)
    assert clock.position() == 0 and clock.playing


def test_playback_clock_end_handling_without_loop():
    now = FakeTime()
    clock = PlaybackClock(now)
    clock.configure(revision=1, duration=10.0, loop=False)
    now.t += 9.8
    assert clock.at_end() and clock.start_position() == 0.0
    now.t += 5
    assert clock.position() == 10.0


def test_effective_state_and_event_names():
    assert effective_state(None, False, False, None) == "IDLE"
    assert effective_state("STREAMING", True, False, None) == "PLAYING"
    assert effective_state("STREAMING", True, True, None) == "DISCONNECTED"  # dashboard closed
    assert effective_state("PAUSED", True, False, None) == "PAUSED"
    assert effective_state("STOPPED", True, True, None) == "STOPPED"  # an explicit stop wins
    assert effective_state("SOURCE_ERROR", True, False, None) == "ERROR"
    assert effective_state("CONNECTING", False, False, "tls failed") == "DISCONNECTED"
    assert effective_state("CONNECTING", False, False, None) == "READY"
    assert event_type("PLAYING", False) == "CAMERA_STREAM_STARTED"
    assert event_type("PLAYING", True) == "CAMERA_STREAM_RESUMED"
    assert event_type("PAUSED", True) == "CAMERA_STREAM_PAUSED"
    assert event_type("DISCONNECTED", True) == "CAMERA_DISCONNECTED"


def test_state_versions_strictly_increase_across_restarts():
    wall = [1_000]
    versions = StateVersions(lambda: wall[0])
    first, second = versions.next(), versions.next()
    assert first < second
    wall[0] = 500  # clock stepped back
    assert versions.next() > second
    restarted = StateVersions(lambda: 5_000)
    assert restarted.next() > second


# ---------------------------------------------------------------- window layout
@pytest.mark.parametrize("layout,count,expected", [
    ("auto", 1, (1, 1)), ("auto", 4, (2, 2)), ("auto", 7, (3, 3)), ("auto", 13, (4, 4)),
    ("2x2", 9, (2, 2)), ("3x2", 2, (3, 2)), ("3x3", 1, (3, 3)),
])
def test_grid(layout, count, expected):
    assert grid(layout, count) == expected


def test_window_bounds_tile_then_cascade():
    screen = {"left": 0, "top": 34, "width": 1728, "height": 1049}
    bounds = window_bounds("2x2", 6, screen)
    assert bounds[0] == {"left": 0, "top": 34, "width": 864, "height": 524}
    assert bounds[3] == {"left": 864, "top": 34 + 524, "width": 864, "height": 524}
    assert bounds[4] == {"left": 32, "top": 66, "width": 864, "height": 524}  # second layer cascades
    for b in window_bounds("auto", 8, screen):
        assert b["left"] + b["width"] <= 1728 and b["top"] + b["height"] <= 34 + 1049


def test_window_bounds_never_below_chrome_minimum_width():
    screen = {"left": 0, "top": 25, "width": 1440, "height": 875}
    bounds = window_bounds("3x3", 9, screen)
    assert {b["width"] for b in bounds} == {MIN_WINDOW_WIDTH}
    assert [b["left"] for b in bounds[:3]] == [0, 470, 940]
    assert max(b["left"] + b["width"] for b in bounds) == 1440
    assert [b["top"] for b in bounds[::3]] == [25, 25 + 291, 25 + 2 * 291]
    narrow = window_bounds("3x2", 6, {"left": 0, "top": 0, "width": 400, "height": 600})
    assert all(b["left"] == 0 and b["width"] == MIN_WINDOW_WIDTH for b in narrow)


# ---------------------------------------------------------------- tickets
def test_login_tickets_are_single_use_bound_and_short_lived(monkeypatch):
    tickets = LoginTickets(ttl_s=60)
    token = tickets.issue("camera-01", "camera_01")
    assert tickets.redeem(token, "camera-02") is None  # another dashboard: refused and consumed
    assert tickets.redeem(token, "camera-01") is None
    token = tickets.issue("camera-01", "camera_01")
    assert tickets.redeem(token, "camera-01") == "camera_01"
    assert tickets.redeem(token, "camera-01") is None  # single use
    clock = [1000.0]
    monkeypatch.setattr("supervisor.demo_access.time.monotonic", lambda: clock[0])
    token = tickets.issue("nvr", "nvr_admin")
    clock[0] += 61
    assert tickets.redeem(token, "nvr") is None
    assert tickets.redeem("short", "nvr") is None and tickets.redeem(None, "nvr") is None
    assert token not in repr(tickets._tickets)  # only hashes are kept


# ---------------------------------------------------------------- demo accounts
def running_rows(cameras, managers):
    rows = {"camera": [{"id": f"c{i}", "slot_index": i, "status": "RUNNING"} for i in range(1, cameras + 1)],
            "manager": [{"id": f"m{i}", "slot_index": i, "status": "RUNNING"} for i in range(1, managers + 1)]}
    return lambda kind: rows[kind]


def test_demo_accounts_follow_topology_and_demo_mode(tmp_path):
    db = Database(tmp_path / "s.db", MIGRATIONS)
    accounts = AccountStore(db)
    accounts.create("nvr_admin_like", ("nvr_operator",), "pw")
    accounts.create("camera_02", ("camera_operator",), "permanent-pw")  # a permanent account with a demo name
    topology = {"rows": running_rows(2, 1)}
    registry = DashboardRegistry(Settings(demo_mode=True), lambda kind: topology["rows"](kind))
    credentials = DemoCredentials(tmp_path / "secrets" / "demo-credentials.json")
    demo = DemoAccounts(accounts, credentials, registry)

    summary = demo.sync(True)
    assert sorted(summary["created"]) == ["camera_01", "manager_01", "nvr_admin", "security_admin"]
    assert summary["skipped"] == ["camera_02"]
    stored = json.loads(credentials.path.read_text())
    assert stat.S_IMODE(credentials.path.stat().st_mode) == 0o600
    assert accounts.authenticate("camera_01", stored["camera_01"]).scope == "camera-01"
    manager = accounts.authenticate("manager_01", stored["manager_01"])
    assert manager.manager_id == "m1" and manager.roles == frozenset({"viewer"})
    assert not accounts.get("camera_02").demo and accounts.authenticate("camera_02", "permanent-pw")

    topology["rows"] = running_rows(1, 2)
    summary = demo.sync(True)
    assert summary["created"] == ["manager_02"]
    assert demo.sync(True)["created"] == []  # idempotent

    summary = demo.sync(False)
    assert set(summary["revoke"]) >= {"camera_01", "manager_01", "manager_02", "nvr_admin", "security_admin"}
    assert accounts.authenticate("camera_01", stored["camera_01"]) is None
    assert accounts.authenticate("nvr_admin_like", "pw") is not None  # permanent accounts untouched
    db.close()


def test_instance_cookies_never_collide():
    assert cookie_name("camera", "camera-01") != cookie_name("camera", "camera-02") != cookie_name("camera")
    assert all(name.startswith("__Host-") for name in (cookie_name("viewer", "manager-03"), cookie_name("nvr")))
    sessions = SessionStore()

    class Account:
        username, roles, manager_id, scope, demo = "camera_01", frozenset({"camera_operator"}), None, "camera-01", True
    token, _ = sessions.create("camera", Account(), "camera-01")
    assert sessions.get("camera", token, "camera-01") is not None
    assert sessions.get("camera", token, "camera-02") is None  # same token on another dashboard
    assert sessions.get("camera", token, None) is None  # or on the combined console
