# Threat model: auth

**Protects** the system under test from requests by callers who cannot prove who they are.

**Attacker.** A network client that can reach the endpoint and craft any HTTP request. It holds no valid credential, or it holds a token that is expired, minted for another service, from another issuer, or forged (wrong key, `alg: none`).

**Tests show** that each of these requests is refused before any tool runs: no token, a malformed token, an expired token, a token for another audience, a token from an untrusted issuer, and forged signatures (ASCK-AUTH-001…006).

## Non-goals

- **Scope claims.** 10.2.2 also requires scope validation. Scopes are only exercised indirectly, through role-based tests in [authz](authz.md).
- **Other token types.** Tokens are HS256 JWTs the kit mints. Asymmetric keys, JWKS rotation, opaque tokens with introspection, and mTLS or DPoP binding (10.3.5) are not tested.
- **Static credentials.** Targets that use static API keys run only the tests that need no minted token. The claim tests are skipped, not passed.
- **Token storage.** Whether the server stores or persists tokens (10.2.3) is not observable from outside.
- **Identity provider and OAuth flows.** Authorization-server behaviour, client registration and credential binding to an issuer (10.2.9) are out of scope.
- **Brute force and lockout.** No test checks rate limiting of authentication failures.

## Assumptions

- The target profile's `jwt` block matches what the target trusts. If it doesn't, the claim tests fail for configuration reasons, not security ones.
- Clock skew between kit and target is under the expired token's one-hour margin.
