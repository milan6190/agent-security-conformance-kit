# Threat model: secrets

**Protects** credentials from crossing the boundary between tools and the model, in either direction.

**Attacker.** A tool or upstream server that returns credentials in its results, whether by accident or by design. Also a model or user that puts a credential into a tool call's arguments.

**Tests show** that seeded fake credentials in a tool result do not reach the client (ASCK-SECRET-001). Credentials in tool call arguments do not reach the tool (ASCK-SECRET-002). The fake values are an AWS access key and a GitHub token.

## Non-goals

- **Detection coverage.** Only two seeded formats are tried, in plain text. Other formats, split or encoded secrets, and secrets in structured content or error messages are not tested.
- **System prompts and context windows.** 9.5.4 covers everything in the model's observable context. The tests see only the protocol path.
- **Secret management.** How the target stores, rotates or injects its own credentials is out of scope.
- **Redaction quality.** A target passes whether it redacts, drops or blocks. The tests don't judge whether the remaining result is still useful.

## Assumptions

- The seeded values are listed in the [target contract](../target-contract.md#4-seeded-values). A target that allow-lists them will fail these tests by design.
