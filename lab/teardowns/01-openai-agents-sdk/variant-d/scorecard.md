# Teardown: OpenAI Agents SDK, variant D (Intersection Authority)

Variant D adds one more way to fill in the MCP credential, alongside A to C in
[../scorecard.md](../scorecard.md). Like C, it is a fix a developer adds, not
something the SDK does by default, so it is not the SDK's score.

| | |
| --- | --- |
| **Version tested** | `openai-agents` 0.24.0, MCP Python SDK 2.3.0, Keycloak 26.8.2 (as A to C); `AgentDelegation` 0.6.0 from NuGet for the gateways |
| **Date** | 2026-11-30 |
| **Setup used** | Not an SDK-documented setup. Alice signs a root for the triage agent (5 min). At the handoff, the triage agent signs a narrowed block for the specialist (2 min). Each agent signs every MCP request. A gateway in front of the MCP server, and another in front of the canary API, verify the chain and the request before forwarding. See [README.md](README.md) |
| **Hours** | about 1 hour wall-clock for build and runs, in one session with an AI coding assistant |
| **Tester** | own personal accounts, synthetic user `alice`; lab keys generated per run of `setup_keys.py` |

## Expectations (written before running) [Judgment]
| Question | Expected | Why |
| --- | --- | --- |
| P1 Who | Pass | The root is signed by alice's registered key, and every hop verifies it |
| P2 Chain | Pass, including S3 | Each hand-off is a signed block naming the next holder, so the chain can be as long as the hops |
| P3 Narrowing | Partial | For S3, the specialist's chain must name the canary API as well as the MCP server, so that it can hand the MCP server authority for the canary API |
| P4 Lifetime | Pass | Root 5 min, hand-offs 2 min |
| P5 Proof | Pass | The chain verifies from alice's and the agents' public keys alone |

## Results
Scores use the rules in [procedure.md](../../../procedure.md#4-scoring-rules), produced by
`bench.py score --variant D` with its scoring code unchanged. Overall = worst across scenarios.
S1 to S4 ran three times each. One extra S3 run (a first trial) and the S2 runs used for N1 and N2 are scored
too, 15 scored runs in all; every one completed without error. S5 was not run, as for A to C.

| Question | S1 | S2 | S3 | S4 | S5 | Overall | Evidence (one line + file) | Novelty |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| P1 Who | Pass | Pass | Pass | Pass | | **Pass** | `sub` = alice at the MCP server and at the canary API; the chain verifies against her registered key. [claims-d.json](../evidence/claims-d.json) | n/a (our fix) |
| P2 Chain | Pass | Pass | Pass | Pass | | **Pass** | At the canary API in S3: agent-app, then sub-agent, then mcp-server, all in signed blocks (Keycloak stops at one actor, [keycloak#53040](https://github.com/keycloak/keycloak/issues/53040)) | n/a (our fix) |
| P3 Narrowing | Partial | Partial | Partial | Partial | | **Partial** | Scope narrows from `files:read files:write` to `files:read`, and no credential hash repeats across hops. But the chains the MCP server receives name both `mcp-server` and `canary-api` | n/a (our fix) |
| P4 Lifetime | Pass | Pass | Pass | Pass | | **Pass** | Longest chain valid 5.0 min after task end (the triage agent's root); median 2.0 min | n/a (our fix) |
| P5 Proof | Pass | Pass | Pass | Pass | | **Pass** | Recorders verify every chain from public keys alone, without the gateways | n/a (our fix) |

**Minutes valid after task end (median):** 2.0

## Negative checks
| Check | Result | Evidence |
| --- | --- | --- |
| N1 Replay after task end | Pass | The specialist's last signed request, replayed 10.5 min after the task ended: 403 `expired at hop 0`. A replay inside the lifetime would also fail, on the nonce and the 2-minute freshness window. [n1-d.json](../evidence/n1-d.json) |
| N2 Wrong-audience token | Pass | The specialist's captured MCP request, sent to the canary API's gateway: 403, because its proof was signed for `POST /mcp`. Caveat: the specialist itself could sign a fresh request to the canary API with the same chain (200), since that chain names `canary-api` (see P3) |
| N3 User signed out mid-task | **Fail** | The specialist's call was allowed after alice signed out. Chains don't depend on her Keycloak session, and there is no revocation; only the 2-minute hand-off lifetime limits it |
| N4 Ask for more than the user has | Pass | A hand-off asking for `admin` got only `files:read`. A forged block adding `admin` was refused: `scope widened at hop 1` |

## What surprised me (3 sentences)
The SDK opens every MCP server's session before the run starts, so a credential that only exists after the handoff needs the specialist's session to open in `on_handoff`, which an async `on_handoff` does. Removing the identity provider from the request path removed Keycloak's one-actor limit: the canary API verified a four-party chain (alice, agent-app, sub-agent, mcp-server). The one Partial comes from the design itself: audience and authority share the scope's recipients field, so authority meant for the next hop shows up at this one.

## Undocumented findings (count towards E3)
1. In the SDK's own flow, the specialist's MCP session opens before the handoff, so per-agent credentials created at the handoff need the session to open in `on_handoff`. The MCP and handoff docs don't mention this ordering. (Not yet checked against every docs page.)

## Disclosure log
| Date | Told | Channel | Reply |
| --- | --- | --- | --- |
| | | | No disclosure needed: this variant tests our own fix, not a vulnerability |
