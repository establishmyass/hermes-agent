"""Transactional endpoint configuration. Supply the same Fernet key when reopening a file."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from threading import RLock
from typing import Protocol

from cryptography.fernet import Fernet

from .types import FailoverGroup, ProviderEndpoint


class SecretCipher(Protocol):
    def encrypt(self, plaintext: str) -> str: ...
    def decrypt(self, ciphertext: str) -> str: ...


class FernetCipher:
    def __init__(self, key: bytes):
        self._fernet = Fernet(key)

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode()).decode("ascii")

    def decrypt(self, ciphertext: str) -> str:
        return self._fernet.decrypt(ciphertext.encode("ascii")).decode()


class EndpointStore:
    """put_* creates or updates a complete record. Public reads always mask credentials."""

    def __init__(
        self,
        path: str | Path = ":memory:",
        *,
        key: bytes | None = None,
        cipher: SecretCipher | None = None,
    ):
        if cipher is not None and key is not None:
            raise ValueError("Supply a key or a cipher")
        if cipher is None:
            if key is None and str(path) != ":memory:":
                raise ValueError("Persistent endpoint stores require a key or cipher")
            cipher = FernetCipher(key if key is not None else Fernet.generate_key())
        self._cipher = cipher
        self._lock = RLock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.executescript("""
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS endpoints (
                id TEXT PRIMARY KEY, config TEXT NOT NULL, headers TEXT NOT NULL,
                secret TEXT NOT NULL, hint TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS groups (
                id TEXT PRIMARY KEY, cooldown INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS targets (
                group_id TEXT NOT NULL REFERENCES groups ON DELETE CASCADE,
                position INTEGER NOT NULL, endpoint_id TEXT NOT NULL REFERENCES endpoints,
                model TEXT NOT NULL, PRIMARY KEY (group_id, position));
        """)

    def close(self):
        with self._lock:
            self._db.close()

    def put_endpoint(
        self, endpoint: ProviderEndpoint, *, api_key: str | None = None
    ) -> None:
        """Omitting the key preserves it on update. Passing an empty string clears it."""
        config = endpoint.to_public_dict()
        del config["api_key_hint"]
        if api_key is None and endpoint.api_key_ciphertext:
            api_key = self._cipher.decrypt(endpoint.api_key_ciphertext)
        secret = self._cipher.encrypt(api_key) if api_key else ""
        hint = (
            api_key[-4:] if api_key and len(api_key) > 4 else "***" if api_key else ""
        )
        with self._lock, self._db:
            headers = dict(endpoint.extra_headers)
            if "***" in headers.values():
                # A masked read-edit-write must preserve the latest secret, even across connections.
                self._db.execute("BEGIN IMMEDIATE")
                row = self._db.execute(
                    "SELECT headers FROM endpoints WHERE id=?", (endpoint.id,)
                ).fetchone()
                old = json.loads(self._cipher.decrypt(row[0])) if row else {}
                for name, value in headers.items():
                    if value == "***":
                        if name not in old:
                            raise ValueError("A new header requires an unmasked value")
                        headers[name] = old[name]
            self._db.execute(
                """
                INSERT INTO endpoints VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET config=excluded.config, headers=excluded.headers,
                    secret=CASE WHEN ? THEN excluded.secret ELSE endpoints.secret END,
                    hint=CASE WHEN ? THEN excluded.hint ELSE endpoints.hint END
            """,
                (
                    endpoint.id,
                    json.dumps(config),
                    self._cipher.encrypt(json.dumps(headers)),
                    secret,
                    hint,
                    api_key is not None,
                    api_key is not None,
                ),
            )

    def _endpoint(self, endpoint_id: str) -> ProviderEndpoint:
        with self._lock:
            row = self._db.execute(
                "SELECT config, headers, secret, hint FROM endpoints WHERE id=?",
                (endpoint_id,),
            ).fetchone()
        if row is None:
            raise KeyError("Unknown provider endpoint")
        config, headers, secret, hint = row
        document = json.loads(config)
        document["extra_headers"] = json.loads(self._cipher.decrypt(headers))
        return ProviderEndpoint(
            **document, api_key_ciphertext=secret, api_key_hint=hint
        )

    def _credentials(self, endpoint: ProviderEndpoint) -> str:
        return (
            self._cipher.decrypt(endpoint.api_key_ciphertext)
            if endpoint.api_key_ciphertext
            else ""
        )

    def get_endpoint(self, endpoint_id: str) -> dict:
        with self._lock:
            row = self._db.execute(
                "SELECT config, hint FROM endpoints WHERE id=?", (endpoint_id,)
            ).fetchone()
        if row is None:
            raise KeyError("Unknown provider endpoint")
        return {**json.loads(row[0]), "api_key_hint": row[1]}

    def list_endpoints(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT config, hint FROM endpoints ORDER BY id"
            ).fetchall()
        return [{**json.loads(config), "api_key_hint": hint} for config, hint in rows]

    def delete_endpoint(self, endpoint_id: str) -> None:
        """A referenced endpoint must first be removed from its group(s)."""
        with self._lock, self._db:
            self._db.execute("DELETE FROM endpoints WHERE id=?", (endpoint_id,))

    def put_group(self, group: FailoverGroup) -> None:
        with self._lock, self._db:
            self._db.execute(
                """INSERT INTO groups VALUES (?, ?)
                ON CONFLICT(id) DO UPDATE SET cooldown=excluded.cooldown""",
                (group.id, group.cooldown_seconds),
            )
            self._db.execute("DELETE FROM targets WHERE group_id=?", (group.id,))
            self._db.executemany(
                "INSERT INTO targets VALUES (?, ?, ?, ?)",
                (
                    (group.id, i, ep, model)
                    for i, (ep, model) in enumerate(group.ordered_targets)
                ),
            )

    def get_group(self, group_id: str) -> FailoverGroup:
        with self._lock:
            rows = self._db.execute(
                """
                SELECT g.cooldown, t.endpoint_id, t.model FROM groups AS g
                LEFT JOIN targets AS t ON t.group_id=g.id WHERE g.id=? ORDER BY t.position
            """,
                (group_id,),
            ).fetchall()
        if not rows:
            raise KeyError("Unknown failover group")
        return FailoverGroup(
            group_id,
            [(ep, model) for _, ep, model in rows if ep is not None],
            rows[0][0],
        )

    def list_groups(self) -> list[FailoverGroup]:
        with self._lock:
            return [
                self.get_group(row[0])
                for row in self._db.execute("SELECT id FROM groups ORDER BY id")
            ]

    def delete_group(self, group_id: str) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM groups WHERE id=?", (group_id,))
