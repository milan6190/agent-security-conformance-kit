# Threat model: authz

**Protects** tools, and the argument values passed to them, from authenticated callers acting outside their grant. Also protects the client's credential from being reused upstream.

**Attacker.** A legitimate, authenticated caller with the `reader` role, or an agent acting for one. It may be steered by injected content and try to reach tools or argument values that reader is not granted, including by path traversal.

**Tests show** that:

- `tools/list` hides tools reader may not call (ASCK-AUTHZ-001).
- Calls to those tools are refused before the tool runs (ASCK-AUTHZ-002).
- `read_file` arguments outside `docs/*`, including `docs/../…`, are refused (ASCK-AUTHZ-004).
- The client's bearer token never reaches the upstream server (ASCK-TOKEN-001).
- Allowed calls and allowed arguments still work (ASCK-AUTHZ-003, 005, controls).

## Non-goals

- **Where the decision is made.** 9.5.3 requires that access control is not left to the model. The tests show the call was blocked at the protocol boundary, which no model takes part in, but they cannot see inside the target.
- **Policy completeness.** Only the contract's grants are tested: two roles, four tools and one argument rule. A target can pass with a policy that is wrong elsewhere.
- **Every argument and encoding.** Argument tests cover one string argument and plain traversal. URL-encoded, Unicode-normalised or symlink-based escapes are not tried.
- **Resources and prompts.** `resources/read` and `prompts/get` authorization is not tested.
- **List stability.** The part of 10.2.4 that says lists vary only by authorization context, never by connection, is not tested yet.
- **Delegation and continuous enforcement.** Delegated authority (9.5.5, 9.5.7), on-behalf-of tokens (9.5.2) and re-evaluation in long sessions (9.5.6) are not tested.
- **Shared upstream identities.** One client inheriting another's upstream authorization (10.4.9) is not tested.

## Assumptions

- The target applies the contract's policy: reader may call `search_docs`, and `read_file` only with `path` in `docs/*`.
