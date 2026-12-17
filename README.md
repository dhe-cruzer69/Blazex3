# cruzx-guardrail

**Least-privilege execution for AI agents.**  
Capability tokens with time, scope, and data constraints. Blacksteel Protocol.

> Status: **Core implementation present — Blacksteel Phase 2 in progress**  
> Evidence-first. Tokens are short-lived, HMAC-bound, and fail-closed on expiry, wrong key, missing scopes, or tampering.

## Mission

Provide short-lived, cryptographically bound capability tokens that constrain what an agent may do (tools, files, network, duration, data classes). Designed for agent control planes where over-privilege is the default risk.

## What is implemented

| Capability | Status | Evidence |
|---|---|---|
| Issue short-lived tokens | Yes | `TokenIssuer.issue` |
| HMAC-SHA256 binding | Yes | Canonical payload + `hmac.compare_digest` |
| Expiry enforcement | Yes | Negative test `test_expired_token_rejected` |
| Wrong-key rejection | Yes | Negative test `test_wrong_key_rejected` |
| Scope / data-class checks | Yes | Negative tests for missing required claims |
| Tamper detection | Yes | Negative test `test_tampered_payload_rejected` |
| Short-key rejection | Yes | Keys < 32 bytes refused |
| CI (ruff, mypy, pytest) | Yes | Fail-closed workflow |

## Quick start

```bash
git clone https://github.com/dhe-cruzer69/Blazex3.git
cd Blazex3
python -m pip install -e ".[dev]"
pytest -q
```

```python
from cruzx_guardrail import TokenIssuer, TokenVerifier
import secrets

key = secrets.token_bytes(32)
issuer = TokenIssuer(key, default_ttl_seconds=300)
verifier = TokenVerifier(key)

token = issuer.issue(
    subject="agent-42",
    scopes={"tool:read", "fs:tmp"},
    data_classes={"public"},
)

verified = verifier.verify(token, required_scopes={"tool:read"})
print(verified.subject, verified.expires_at)
```

## Next gates (not yet claimed)

- Isolation proof (token cannot be escalated after issuance)
- ≥90 % coverage + broader adversarial suite
- Cosign + SBOM on release artifacts
- OpenSSF Scorecard ≥ 7.5
- Integration with agent runtimes / MCP gateways

## Brand

Geometric Dragon + Hexagon visual system (CruzX Blacksteel).  
Palette: near-black / steel / electric cyan / amber accents.

## Links

- [SECURITY.md](SECURITY.md) — vulnerability reporting
- [GOVERNANCE.md](GOVERNANCE.md) — decision process
- Portfolio: [dhe-cruzer69](https://github.com/dhe-cruzer69)

---

*Evidence over claims.*
