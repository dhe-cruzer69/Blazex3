# Governance — cruzx-guardrail (Blazex3)

## Decision authority

- Repository owner: @dhe-cruzer69
- All merges to `main` require the Blacksteel CI baseline to pass.
- Security-sensitive changes (token format, isolation boundaries, CI gates) require explicit owner review.

## Principles

1. **Evidence over claims** — no capability is advertised until it has a failing test that proves the boundary.
2. **Fail-closed** — missing checks, unsigned artifacts, or untested paths are treated as failures.
3. **Least privilege by default** — new features start with the narrowest possible token scope.
4. **Human control on uncertainty** — high-impact actions remain behind explicit approval until proven safe.

## Change process

1. Open a pull request.
2. CI baseline must be green.
3. For security or isolation changes: document the threat model and the negative test that would catch a bypass.
4. Owner merges after review.

## Security reporting

See [SECURITY.md](SECURITY.md). Do not open public issues for vulnerabilities.

## Brand & naming

This repository is the living implementation of **cruzx-guardrail** under the CruzX Blacksteel Protocol.  
Visual identity: Geometric Dragon + Hexagon.
