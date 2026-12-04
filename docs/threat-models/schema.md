# Threat model: schema

**Protects** tools from arguments outside their declared interface, and the model from tool results outside theirs. Also protects the validator itself from hostile schemas.

**Attacker.**
- A caller or steered agent that sends extra, mistyped, missing or oversized arguments.
- A malicious server that returns results breaking its own output schema.
- A malicious server that publishes schemas built to make validation fetch remote content or consume unbounded resources.

**Tests show** that:

- Unrecognized, mistyped, missing and oversized arguments are refused before the tool runs (ASCK-SCHEMA-001…003).
- A result that breaks its `outputSchema` is withheld, while a conforming one gets through (ASCK-SCHEMA-004, 005).
- A schema with a remote `$ref` causes no fetch, and the call is refused (ASCK-SCHEMA-006).
- A schema nested 2,000 levels deep is refused (ASCK-SCHEMA-007).

## Non-goals

- **Full JSON Schema.** Only common keywords are exercised: type, required, additionalProperties, maxLength and local or remote `$ref`. Formats, patterns, combinators (`oneOf`, `allOf`) and conditional schemas are not tested.
- **Every resource bound.** Depth is tested. Very wide schemas, regex denial of service and time budgets are not.
- **`tools/list` validation.** 10.4.1 also covers validating list responses; only `tools/call` results are tested.
- **Manifest privileges.** Declared privileges and resource limits in tool manifests (9.3.3, 9.3.4) are not tested.
- **Unstructured results.** Results without structured content are not validated by these tests.

## Assumptions

- The canary's schemas are authoritative. Tests that add tools name them `asck_*`, and the contract grants them to admin.
