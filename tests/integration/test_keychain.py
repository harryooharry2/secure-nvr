"""Real macOS Keychain storage (no mock backend)."""

import os
import sys

import pytest

from nvrproto.keystore import KeychainKeyStore

pytestmark = [pytest.mark.integration,
              pytest.mark.skipif(sys.platform != "darwin", reason="macOS Keychain only")]


def test_keychain_put_get_delete(tmp_path):
    store = KeychainKeyStore(f"com.securenvr.test.{os.getpid()}", tmp_path / "index.json")
    secret = os.urandom(48)
    try:
        store.put("principal-key", secret)
        assert store.get("principal-key") == secret
        assert store.names() == ["principal-key"]
        assert secret.hex() not in (tmp_path / "index.json").read_text()
    finally:
        store.delete("principal-key")
    assert store.get("principal-key") is None
    assert store.names() == []
