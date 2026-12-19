"""Private key storage in the macOS Keychain (generic passwords, base64 PKCS#8).

An index file lists item names (never values) so `nvrctl reset` can delete them.
"""

from __future__ import annotations

import base64
import fcntl
import json
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Protocol


class KeyStore(Protocol):
    def put(self, name: str, secret: bytes) -> None: ...
    def get(self, name: str) -> bytes | None: ...
    def delete(self, name: str) -> None: ...


class KeychainKeyStore:
    def __init__(self, service: str, index_path: Path) -> None:
        import keyring
        from keyring.backends import macOS

        backend = keyring.get_keyring()
        if not isinstance(backend, macOS.Keyring):
            raise RuntimeError(f"macOS Keychain backend required, found {type(backend).__name__}")
        self._keyring = keyring
        self.service = service
        self.index_path = index_path

    @contextmanager
    def _index(self) -> Iterator[list[str]]:
        self.index_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.index_path, os.O_RDWR | os.O_CREAT, 0o600)
        with os.fdopen(fd, "r+") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            raw = handle.read()
            names: list[str] = json.loads(raw)["items"] if raw.strip() else []
            yield names
            handle.seek(0)
            handle.truncate()
            handle.write(json.dumps({"service": self.service, "items": sorted(set(names))}, indent=2))

    def put(self, name: str, secret: bytes) -> None:
        self._keyring.set_password(self.service, name, base64.b64encode(secret).decode())
        with self._index() as names:
            names.append(name)

    def get(self, name: str) -> bytes | None:
        value = self._keyring.get_password(self.service, name)
        return base64.b64decode(value) if value is not None else None

    def delete(self, name: str) -> None:
        try:
            self._keyring.delete_password(self.service, name)
        except Exception:
            pass
        with self._index() as names:
            while name in names:
                names.remove(name)

    def names(self) -> list[str]:
        with self._index() as names:
            return list(names)


class MemoryKeyStore:
    """In-process store used by tests only."""

    def __init__(self) -> None:
        self._items: dict[str, bytes] = {}

    def put(self, name: str, secret: bytes) -> None:
        self._items[name] = bytes(secret)

    def get(self, name: str) -> bytes | None:
        return self._items.get(name)

    def delete(self, name: str) -> None:
        self._items.pop(name, None)


def default_keystore(paths, config) -> KeychainKeyStore:
    return KeychainKeyStore(config.keychain_service, paths.keychain_index)
