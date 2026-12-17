"""Tests for cruzx-guardrail capability tokens.

Negative tests are first-class: expiry, wrong key, missing scopes,
empty subject, short key, etc. must all fail closed.
"""

from __future__ import annotations

import secrets
import time

import pytest

from cruzx_guardrail import CapabilityToken, TokenError, TokenIssuer, TokenVerifier


def _key() -> bytes:
    return secrets.token_bytes(32)


def test_issue_and_verify_roundtrip() -> None:
    key = _key()
    issuer = TokenIssuer(key, default_ttl_seconds=60)
    verifier = TokenVerifier(key)

    token = issuer.issue(
        subject="agent-1",
        scopes={"tool:read", "fs:tmp"},
        data_classes={"public"},
    )
    verified = verifier.verify(token, required_scopes={"tool:read"})
    assert verified.subject == "agent-1"
    assert "tool:read" in verified.scopes
    assert "public" in verified.data_classes


def test_expired_token_rejected() -> None:
    key = _key()
    issuer = TokenIssuer(key, default_ttl_seconds=1)
    verifier = TokenVerifier(key)

    token = issuer.issue(subject="agent-1", scopes={"tool:read"})
    # Force expiry
    future = token.expires_at + 10
    with pytest.raises(TokenError, match="expired"):
        verifier.verify(token, now=future)


def test_wrong_key_rejected() -> None:
    key_a = _key()
    key_b = _key()
    issuer = TokenIssuer(key_a)
    verifier = TokenVerifier(key_b)

    token = issuer.issue(subject="agent-1", scopes={"tool:read"})
    with pytest.raises(TokenError, match="invalid signature"):
        verifier.verify(token)


def test_missing_required_scope_rejected() -> None:
    key = _key()
    issuer = TokenIssuer(key)
    verifier = TokenVerifier(key)

    token = issuer.issue(subject="agent-1", scopes={"tool:read"})
    with pytest.raises(TokenError, match="missing required scopes"):
        verifier.verify(token, required_scopes={"tool:write"})


def test_missing_required_data_class_rejected() -> None:
    key = _key()
    issuer = TokenIssuer(key)
    verifier = TokenVerifier(key)

    token = issuer.issue(subject="agent-1", scopes={"tool:read"}, data_classes={"public"})
    with pytest.raises(TokenError, match="missing required data classes"):
        verifier.verify(token, required_data_classes={"secret"})


def test_empty_subject_rejected() -> None:
    key = _key()
    issuer = TokenIssuer(key)
    with pytest.raises(TokenError, match="subject"):
        issuer.issue(subject="", scopes={"tool:read"})
    with pytest.raises(TokenError, match="subject"):
        issuer.issue(subject="   ", scopes={"tool:read"})


def test_empty_scopes_rejected() -> None:
    key = _key()
    issuer = TokenIssuer(key)
    with pytest.raises(TokenError, match="scope"):
        issuer.issue(subject="agent-1", scopes=set())


def test_short_key_rejected() -> None:
    with pytest.raises(TokenError, match="32 bytes"):
        TokenIssuer(b"too-short")
    with pytest.raises(TokenError, match="32 bytes"):
        TokenVerifier(b"too-short")


def test_tampered_payload_rejected() -> None:
    key = _key()
    issuer = TokenIssuer(key)
    verifier = TokenVerifier(key)

    token = issuer.issue(subject="agent-1", scopes={"tool:read"})
    # Tamper by reconstructing with different subject but original signature
    tampered = CapabilityToken(
        subject="attacker",
        scopes=token.scopes,
        data_classes=token.data_classes,
        issued_at=token.issued_at,
        expires_at=token.expires_at,
        nonce=token.nonce,
        signature=token.signature,
    )
    with pytest.raises(TokenError, match="invalid signature"):
        verifier.verify(tampered)


def test_dict_roundtrip() -> None:
    key = _key()
    issuer = TokenIssuer(key)
    verifier = TokenVerifier(key)

    token = issuer.issue(subject="agent-1", scopes={"a", "b"})
    as_dict = token.to_dict()
    restored = CapabilityToken.from_dict(as_dict)
    verifier.verify(restored)
