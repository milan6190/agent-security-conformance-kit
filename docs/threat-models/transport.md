# Threat model: transport

**Protects** a locally reachable MCP endpoint from browser-based attacks, and the endpoint itself from oversized requests.

**Attacker.**
- A web page the user visits that makes the browser send requests to the endpoint, either cross-origin or through DNS rebinding with a hostile `Host`.
- A client that sends a very large request body.

**Tests show** that a request with an untrusted `Origin` is refused (ASCK-TRANSPORT-001), as is one with an unexpected `Host` (ASCK-TRANSPORT-002). An 8 MB request body is refused before the tool runs (ASCK-LIMIT-001).

## Non-goals

- **Encryption and authentication of the channel.** Whether remote traffic uses TLS (10.3.1) is not checked.
- **stdio.** Where stdio transport is allowed (10.3.2) is not observable over HTTP.
- **Protocol downgrade.** Whether clients refuse older protocol versions (10.3.4) is a client property; the kit plays the client.
- **Real browsers.** The kit sets the headers a browser would send. It does not drive a browser or test CORS responses.
- **Limit values.** The test shows that some limit exists below 8 MB. It does not establish what the limit is, and it doesn't cover response sizes, header sizes or slow-body attacks.

## Assumptions

- The target's allowed origins and hosts do not include `evil.asck.invalid`.
