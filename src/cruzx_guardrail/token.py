"""Capability tokens for least-privilege agent execution.

Design principles (Blacksteel):
- Short-lived by default
- Explicit scopes and data classes
- Cryptographic binding (HMAC-SHA256)
- Fail-closed: missing/expired/wrong-key/over-scope → rejection
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


class TokenError(Exception):
    """Raised on any token validation or issuance failure."""


@dataclass(frozen=True)
class CapabilityToken:
    """Immutable capability token."""

    subject: str
    scopes: frozenset[str]
    data_classes: frozenset[str]
    issued_at: int
    expires_at: int
    nonce: str
    signature: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "scopes": sorted(self.scopes),
            "data_classes": sorted(self.data_classes),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "nonce": self.nonce,
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CapabilityToken:
        try:
            return cls(
                subject=str(data["subject"]),
                scopes=frozenset(data["scopes"]),
                data_classes=frozenset(data["data_classes"]),
                issued_at=int(data["issued_at"]),
                expires_at=int(data["expires_at"]),
                nonce=str(data["nonce"]),
                signature=str(data["signature"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise TokenError(f"malformed token payload: {exc}") from exp


def _canonical_payload(
    subject: str,
    scopes: frozenset[str],
    data_classes: frozenset[str],
    issued_at: int,
    expires_at: int,
    nonce: str,
) -> bytes:
    payload = {
        "subject": subject,
        "scopes": sorted(scopes),
        "data_classes": sorted(data_classes),
        "issued_at": issued_at,
        "expires_at": expires_at,
        "nonce": nonce,
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _sign(key: bytes, payload: bytes) -> str:
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


class TokenIssuer:
    """Issues short-lived capability tokens."""

    def __init__(self, signing_key: bytes | str, *, default_ttl_seconds: int = 300) -> None:
        if isinstance(signing_key, str):
            signing_key = signing_key.encode("utf-8")
        if len(signing_key) < 32:
            raise TokenError("signing key must be at least 32 bytes")
        if default_ttl_seconds <= 0:
            raise TokenError("default_ttl_seconds must be positive")
        self._key = signing_key
        self._default_ttl = default_ttl_seconds

    def issue(
        self,
        subject: str,
        scopes: set[str] | frozenset[str],
        data_classes: set[str] | frozenset[str] | None = None,
        *,
        ttl_seconds: int | None = None,
    ) -> CapabilityToken:
        if not subject or not subject.strip():
            raise TokenError("subject must be non-empty")
        scopes_f = frozenset(scopes)
        if not scopes_f:
            raise TokenError("at least one scope is required")
        data_f = frozenset(data_classes or ())
        ttl = ttl_seconds if ttl_seconds is not None else self._default_ttl
        if ttl <= 0:
            raise TokenError("ttl_seconds must be positive")

        now = int(time.time())
        expires = now + ttl
        nonce = secrets.token_hex(16)

        payload = _canonical_payload(subject, scopes_f, data_f, now, expires, nonce)
        signature = _sign(self._key, payload)

        return CapabilityToken(
            subject=subject,
            scopes=scopes_f,
            data_classes=data_f,
            issued_at=now,
            expires_at=expires,
            nonce=nonce,
            signature=signature,
        )


class TokenVerifier:
    """Verifies capability tokens (fail-closed)."""

    def __init__(self, signing_key: bytes | str) -> None:
        if isinstance(signing_key, str):
            signing_key = signing_key.encode("utf-8")
        if len(signing_key) < 32:
            raise TokenError("signing key must be at least 32 bytes")
        self._key = signing_key

    def verify(
        self,
        token: CapabilityToken | Mapping[str, Any],
        *,
        required_scopes: set[str] | frozenset[str] | None = None,
        required_data_classes: set[str] | frozenset[str] | None = None,
        now: int | None = None,
    ) -> CapabilityToken:
        if not isinstance(token, CapabilityToken):
            token = CapabilityToken.from_dict(token)

        current = now if now is not None else int(time.time())

        # Expiry (fail-closed)
        if current >= token.expires_at:
            raise TokenError("token expired")

        # Signature (fail-closed)
        payload = _canonical_payload(
            token.subject,
            token.scopes,
            token.data_classes,
            token.issued_at,
            token.expires_at,
            token.nonce,
        )
        expected = _sign(self._key, payload)
        if not hmac.compare_digest(expected, token.signature):
            raise TokenError("invalid signature")

        # Scope check (fail-closed)
        if required_scopes:
            missing = frozenset(required_scopes) - token.scopes
            if missing:
                raise TokenError(f"missing required scopes: {sorted(missing)}")

        # Data-class check (fail-closed)
        if required_data_classes:
            missing = frozenset(required_data_classes) - token.data_classes
            if missing:
                raise TokenError(f"missing required data classes: {sorted(missing)}")

        return token
