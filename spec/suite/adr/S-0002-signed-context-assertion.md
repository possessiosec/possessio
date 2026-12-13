# S-0002 · Signed context assertion to the legacy backend

**English** · [Português (Brasil)](S-0002-signed-context-assertion.pt-BR.md)

- Status: **accepted** by the maintainer on 2026-11-27 · proposed 2026-11-27
- Context: after the gate decides, the backend must learn who called and from which device. Plain headers are trustworthy only if nobody else can reach the backend or set them; in the lab, a forged certificate header passed when a middle hop was reachable without the edge.
- Decision (variant B, the most secure): the adapter forwards `Possessio-Context`, a JWS signed by the gate (ES256, key in KMS), bound to method, URL and request id, valid ≤ 30 s, with identifiers only (BK-X10..X15), and every backend verifies it with the verifier library for its language. Plain headers `X-Possessio-User`/`-Device` are off. They are an exception, not a mode: enabled per backend only when `doctor --probe` shows the backend cannot verify the JWS, the hop is mTLS or an isolated network (`trust: hop-mtls`), and the operator confirms the risk shown by the wizard; the exception is recorded with owner and expiry like `monitor` (BK-X14).
- Rejected alternatives: plain headers as a normal fallback (variant A; one network mistake becomes impersonation for every backend that uses them); plain headers only (one network mistake becomes impersonation); forwarding the original token (backend would need DPoP logic, and the token becomes replayable inside); mTLS on the hop only (proves the hop, not the request).
- Consequences: key management for the assertion key (inventory, rotation, BK-X12); backends that verify gain defence in depth; those that do not keep the hop rule as the only line.
