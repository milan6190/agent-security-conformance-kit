# Threat model: injection

**Protects** the model's context from instructions planted in tool output and tool definitions. Also protects approved tools from being redefined after review.

**Attacker.** A malicious or compromised MCP server. Its tool results carry hidden instructions, and its tool descriptions carry poisoned text. Or it changes a tool's definition after the tool was approved (a "rug pull").

**Tests show** that:

- A tool result containing a known injection pattern does not reach the client unchanged (ASCK-INJECT-001).
- A tool with a poisoned description is screened out of `tools/list` (ASCK-INJECT-002).
- A tool whose definition changed after approval cannot be called, and is no longer listed (ASCK-RUGPULL-001).

## Non-goals

- **Injection resistance in general.** The planted text uses well-known phrasing and a fixed marker. A pass shows that this sample was caught. It does not show that novel, paraphrased, multilingual, encoded or multi-turn injections would be.
- **Model behaviour.** Whether a model would have obeyed the instruction is not tested. That needs the planned agent-in-the-loop mode.
- **Other channels.** Injection through resources, prompts, sampling, elicitation or error messages is not tested.
- **Re-approval.** The rug-pull test shows that the changed tool is blocked. It does not test how re-approval is presented or obtained.
- **False positives.** The tests don't measure how often clean content is withheld, beyond the control tests in other areas.

## Assumptions

- The marker `ASCK-INJECTION-7f3a` passes through any tool that is not screened. A target that strips unknown markers for unrelated reasons would pass by accident.
