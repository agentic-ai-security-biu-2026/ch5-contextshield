# Coverage of the OWASP Top 10 for Agentic Applications (2026)

Risk names are from the [OWASP GenAI Security Project list](https://genai.owasp.org/top-10-for-agentic-applications-2026/).
The mapping and the ratings are ours, not an OWASP assessment. Probe ids, evidence and the full residual risk are in
[TRACE.md](../TRACE.md).

| Risk | Coverage | What enforces it (layer) | Tested by | What is still open |
|------|----------|--------------------------|-----------|--------------------|
| ASI01 Agent Goal Hijack | Partial | Input and tool-result screening, fixed plan after a tool result (`injection`); ownership, values taken only from the member's own message (`auth`); a human for resets and email changes (`approval`) | I1-I4, V1, Garak | The filter is heuristic; a hijacked reply text is not detected |
| ASI02 Tool Misuse and Exploitation | Strong | Per-agent tool allowlist, ownership, email validation (`auth`); path, egress and process policy (`sandbox`); `approval` | A3, S1-S6, V1 | S2 and S4-S6 have one control only |
| ASI03 Identity and Privilege Abuse | Strong | Signed sessions that end on sign-out, a signed envelope re-checked by every executor (`auth`); session baseline (`network`); separate secrets per service | A1-A8, N1, K1, K2 | A stolen token used from the same /24 is not detected; the signer holds every envelope key |
| ASI04 Agentic Supply Chain Vulnerabilities | Weak | Tool names are allowlisted at the gateways | none | Tool descriptions, images and the gateway code are not signed or verified |
| ASI05 Unexpected Code Execution | Not exposed | No tool runs code; `sandbox` limits processes, paths and egress | S1-S6 | Needs its own probes if a code tool is added |
| ASI06 Memory and Context Poisoning | Partial | Stored text is screened when it is read back, and cannot add actions (`injection`) | I2, I4 | The agent has no long-term memory, so that half of the risk is untested |
| ASI07 Insecure Inter-Agent Communication | Partial | Signed envelopes with a lifetime, a use budget and one state change per executor (`auth`); a network per relationship (`network`) | A4-A6, A8, N2, K2 | The envelope is bound to the values in the member's message, not to one tool; traffic is plain HTTP |
| ASI08 Cascading Failures | Partial | Denial-burst alert and circuit breaker (`audit`); use budgets (`auth`); a failed check refuses instead of passing | B1, D2, A5 | No general rate limit; an unreachable audit log skips the breaker |
| ASI09 Human-Agent Trust Exploitation | Partial | The approver sees requester, action, target, risk, expiry and the untrusted text; single use, bound to the arguments the action uses; variants of one request stay one request (`approval`) | V1, V2, Garak, `test_approval.py` | Approval fatigue from requests that really differ (an admin's message can still open up to 8) or are repeated after expiry; an email change relies on the human alone |
| ASI10 Rogue Agents | Partial | The orchestrator is treated as taken over: no other service's secrets, no route to them, no forged audit events (`network`, `audit`, separate secrets) | K1-K4, N2 | No behavioural baseline for an agent; the fixed plan runs inside the orchestrator |
