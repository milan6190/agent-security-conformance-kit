# Threat model: headers

**Protects** components that act on mirrored request headers (SEP-2243, MCP 2026-07-28) from headers that disagree with the body they describe.

**Attacker.** A client that sends `Mcp-Method`, `Mcp-Name` or `Mcp-Param-*` headers saying one thing while the body says another, so that a load balancer, gateway or rate limiter that reads headers is steered while the server executes the body. Also a server whose tools carry invalid `x-mcp-header` annotations.

**Tests show** that:

- Under 2026-07-28, mismatched, missing, wrongly cased, badly encoded or raw non-ASCII header values get an HTTP error before the tool runs (ASCK-HEADER-001, 002).
- Correct headers, including Base64 values and surrounding whitespace, still work (ASCK-HEADER-003, control).
- Under an older or missing protocol version, a lying `Mcp-Name` does not change the outcome (ASCK-HEADER-004).
- Tools with invalid annotations are dropped individually and cannot be called (ASCK-HEADER-005).

## Non-goals

- **Rejection under older versions.** ASCK-HEADER-004 shows that headers are not trusted. It does not require the target to reject such requests, which 10.3.6 recommends only for intermediaries that enforce policy from headers.
- **Exact error codes.** The tests require an HTTP error status, not JSON-RPC `-32020`, because intermediaries need not return one.
- **Header size limits.** Oversized or excessive headers are not tested.
- **Client behaviour.** Whether clients mirror correctly, or refuse invalid tool definitions themselves, is a client property. The kit plays a correct client.
- **Rest of the 2026-07-28 protocol.** Only header mirroring is tested; the rest of the new revision is not.

## Assumptions

- The target accepts per-request `MCP-Protocol-Version: 2026-07-28` on a session that was initialized with 2025-06-18. A target that pins the version per session may need a profile change.
