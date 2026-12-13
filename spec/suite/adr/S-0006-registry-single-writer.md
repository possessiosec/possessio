# S-0006 · Device registry with a single writer

**English** · [Português (Brasil)](S-0006-registry-single-writer.pt-BR.md)

- Status: **accepted** by the maintainer on 2026-11-27 · proposed 2026-11-27
- Context: when binding is enforced through the registry rather than through a certificate thumbprint in the token, the registry becomes what an attacker wants to change. A stale cache is the real revocation delay.
- Decision: only `possessio-enroll` changes device state; the gate and IdP extensions append binding observations through a call that cannot change state; every write is audited append-only; readers cache ≤ 60 s and fail closed when the registry is unavailable. Devices, DBSC sessions and passkey credentials are separate tables (BK-A30..A33).
- Rejected alternatives: letting the gate register devices on first sight (trust on first use for whoever arrives first); one table for all bindings (revoking one would revoke the others).
- Consequences: enrollment availability matters for new devices only; revocation latency is bounded and reported (BK-A40).
