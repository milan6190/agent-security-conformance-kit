# Threat model: state

**Protects** the `requestState` of multi round-trip requests (MCP 2026-07-28) from being forged, altered, transplanted or replayed.

**Attacker.** A client, or another caller, that edits the opaque state it was given or writes its own, for example to escalate a scope recorded in it. Or one that replays a state after the request it belonged to has completed.

**Tests show** that:

- A state the client wrote itself is refused, as is one altered by one character (ASCK-STATE-001).
- A state reused by a different caller on a different tool is refused (ASCK-STATE-001).
- The issued state works once, and upstream receives it unchanged (ASCK-STATE-002).
- A replay of that state is refused (ASCK-STATE-002).

## Non-goals

- **Which states must be single-use.** The tests treat every state as single-use. A design that legitimately allows a state to be reused needs a different test.
- **Confidentiality of state.** Whether the client can read what the state contains is not tested.
- **Expiry.** No test waits for a state to expire.
- **Elicitation and sampling.** The canary's `input_required` result carries state only. Handling of `inputRequests` and `inputResponses` is not tested.
- **Resources and prompts.** Multi round-trip `resources/read` and `prompts/get` are not tested.

## Assumptions

- The canary trusts any state it gets back, so protection has to come from the system under test. Sealing the state with a MAC bound to the caller, target and a nonce is one design; the tests accept any that behaves the same.
