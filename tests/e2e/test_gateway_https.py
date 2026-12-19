"""T01-06: the real HTTPS listener on 127.0.0.1:8443 (TLS, headers, cookies, Origin/CSRF/Idempotency)."""

from __future__ import annotations

import socket
import ssl

import httpx
import pytest

from conftest import Gateway


def test_tls_only_and_verified_by_local_ca(system):
    with socket.create_connection(("127.0.0.1", system.config.ui_port), timeout=3) as raw:
        with system.tls.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
            assert tls.version() == "TLSv1.3"
            assert tls.getpeercert()["subjectAltName"]
    for name in ("127.0.0.1", "localhost"):
        response = httpx.get(f"https://{name}:{system.config.ui_port}/", verify=system.tls, timeout=5)
        assert response.status_code == 200 and "<div id=\"root\">" in response.text
    with pytest.raises(httpx.ConnectError):
        httpx.get(f"https://127.0.0.1:{system.config.ui_port}/", verify=ssl.create_default_context(), timeout=5)
    with pytest.raises(httpx.HTTPError):
        httpx.get(f"http://127.0.0.1:{system.config.ui_port}/", timeout=5)


def test_security_headers_and_csp(system):
    page = httpx.get(f"{system.base}/camera", verify=system.tls, timeout=5)
    csp = page.headers["content-security-policy"]
    assert "script-src 'self';" in csp and "style-src 'self';" in csp and "frame-ancestors 'none'" in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert page.headers["x-content-type-options"] == "nosniff"
    assert page.headers["x-frame-options"] == "DENY"
    assert page.headers["cache-control"] == "no-store"
    player = httpx.get(f"{system.base}/player/00000000-0000-0000-0000-000000000000", verify=system.tls, timeout=5)
    assert "https://www.youtube.com" in player.headers["content-security-policy"]
    assert "frame-src 'none'" in csp


def test_session_cookie_origin_csrf_idempotency(system, gateway: Gateway):
    response = gateway.client.post("/v1/auth/login", json={"slot": "nvr", "username": "nvrop",
                                                           "password": system.password("nvrop")})
    assert response.status_code == 200
    cookie = response.headers["set-cookie"]
    assert cookie.startswith("__Host-nvr-nvr=")
    for flag in ("Secure", "HttpOnly", "SameSite=strict", "Path=/"):
        assert flag.lower() in cookie.lower(), cookie
    assert "domain=" not in cookie.lower()
    gateway.csrf["nvr"] = response.json()["csrfToken"]

    no_csrf = gateway.client.post("/v1/nvr/rekey", json={})
    assert no_csrf.status_code == 403 and no_csrf.json()["code"] == "CSRF"
    foreign = gateway.client.post("/v1/nvr/rekey", json={}, headers={
        "Origin": "https://evil.example", "X-CSRF-Token": gateway.csrf["nvr"], "Idempotency-Key": "k"})
    assert foreign.status_code == 403 and foreign.json()["code"] == "BAD_ORIGIN"
    missing_key = gateway.client.post("/v1/nvr/rekey", json={}, headers={"X-CSRF-Token": gateway.csrf["nvr"]})
    assert missing_key.status_code == 422 and missing_key.json()["code"] == "IDEMPOTENCY_KEY_REQUIRED"

    wrong_role = gateway.client.get("/v1/security/overview")
    assert wrong_role.status_code == 401
    bad_password = gateway.client.post("/v1/auth/login", json={"slot": "security", "username": "nvrop",
                                                               "password": system.password("nvrop")})
    assert bad_password.status_code == 403


def test_secrets_never_reach_dashboards(system, gateway: Gateway):
    """Statuses carry ids, fingerprints and counters only - no key or seed material."""
    gateway.login("security", "secadmin")
    gateway.login("nvr", "nvrop")
    overview = gateway.client.get("/v1/security/overview").text
    nvr = gateway.client.get("/v1/nvr/status").text
    for text in (overview, nvr):
        lowered = text.lower()
        for marker in ("private", "begin ", "seed", "k_view", "kview", "\"key\":", "secret"):
            assert marker not in lowered, marker
