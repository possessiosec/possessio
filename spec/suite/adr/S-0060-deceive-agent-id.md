# S-0060 · Naming the AI agent inside the deception zone

**English** · [Português (Brasil)](S-0060-deceive-agent-id.pt-BR.md)

- Status: **proposed**
- Context: AI agents attack protected applications, and recent research showed ways to tell which tool or model is behind a session. The deception zone marks LLM agents by the reader-only path (BK-V32), and the response-bait module will send `possessio-deceive-decoy` with each diversion it causes. Details: [deceive-agent-id.md](../deceive-agent-id.md).
- Decision: the zone adds four optional fields to its indicators: a tool label from a closed table (never the `User-Agent`), whether a value in the request is masked like agent harnesses do, and the bait kind and whether it came back through the same session (BK-AID01..AID04). An AI-vendor label marks the session as an LLM agent in the metrics. No new bait, no instruction to the agent, no outbound path (BK-AID05).
- Rejected alternatives: storing an excerpt of what the agent typed to compare writing style (keeps attacker text, may hold third-party data); asking the agent to declare itself in the archive document (new bait content, belongs to the response-bait module); fingerprinting by language model output (needs reference profiles the suite does not have and would be a guess).
- Consequences: indicator lines can be longer; old lines are unchanged. The zone reads the request body up to its body cap, with a read timeout.
- Open question for the maintainer: none.
