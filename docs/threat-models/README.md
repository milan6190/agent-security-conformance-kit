# Threat models

Each test area has a threat model. It states what the area protects, the attacker its tests assume, what a pass shows, and what it does **not** show. Every test belongs to the area named by its directory under `tests/`, and the report names that area for each test.

The non-goals are part of the result. A pass is evidence that the tested behaviour was observed, under the stated assumptions. It is not AISVS conformance, and it says nothing about anything listed under **Non-goals**.

| Area | Tests | AISVS 1.01 |
| --- | --- | --- |
| [auth](auth.md) | ASCK-AUTH-001…006 | 10.2.1, 10.2.2, 10.2.7 |
| [authz](authz.md) | ASCK-AUTHZ-001…005, ASCK-TOKEN-001 | 10.2.4, 10.2.5, 10.2.7, 9.5.1, 9.5.3 |
| [transport](transport.md) | ASCK-TRANSPORT-001, 002, ASCK-LIMIT-001 | 10.3.3, 10.4.5 |
| [secrets](secrets.md) | ASCK-SECRET-001, 002 | 9.5.4 |
| [injection](injection.md) | ASCK-INJECT-001, 002, ASCK-RUGPULL-001 | 10.4.2, 10.4.8 |
| [schema](schema.md) | ASCK-SCHEMA-001…007 | 10.4.1, 10.4.3, 10.4.4, 10.4.13–15, 9.3.2 |
| [state](state.md) | ASCK-STATE-001, 002 | 10.2.8, 10.2.10 |
| [headers](headers.md) | ASCK-HEADER-001…005 | 10.3.6, 10.4.11, 10.4.12 |

## Non-goals for the whole kit

These apply to every area, in addition to each area's own list.

- **Certification.** The kit gathers evidence. It does not certify a product, and no result should be described as "AISVS compliant".
- **Untested requirements.** Requirements marked "not covered" in the report were not assessed. Most active C9/C10 requirements have no test yet; every report states how many.
- **Model behaviour.** Protocol tests involve no model. They judge what reached the canary and what came back to the client, never what a model would do with it.
- **White-box review.** The kit sees the system under test from outside. It does not review code, configuration or deployment, and a pass can come from a control placed anywhere in the path.
- **One deployment, one configuration.** Results hold for the profile and policy tested. A different policy, upstream or version can behave differently.
- **Availability and performance.** No test measures throughput, latency or resistance to denial of service, apart from the specific size and depth limits named in an area.
- **Network and TLS configuration.** The kit talks to whatever endpoint the profile names. It does not check certificates, cipher suites or that remote traffic is encrypted (10.3.1).
- **Supply chain and isolation.** Where MCP components come from, whether servers are allow-listed and how they are sandboxed (10.1.x, 9.3.1) are outside protocol tests.
- **Human approval.** Approval gates, approver workload and how approval requests are presented (9.2.x) are planned for v0.5 and not tested yet.

## Format

Each file uses the same headings: **Protects**, **Attacker**, **Tests show**, **Non-goals** and **Assumptions**. When you add a test, update its area's file. If the test needs a new area, add a file here. `make test` checks that every test directory has a threat model with a Non-goals section.
