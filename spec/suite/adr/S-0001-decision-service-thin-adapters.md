# S-0001 · One decision service, thin enforcement adapters

**English** · [Português (Brasil)](S-0001-decision-service-thin-adapters.pt-BR.md)

- Status: **accepted** by the maintainer on 2026-11-27 · proposed 2026-11-27
- Context: legacy APIs sit behind many kinds of proxies and gateways (Envoy, nginx, Kong, commercial API gateways). Reimplementing DPoP and binding in each is how implementations diverge, and divergence in a validator means one of them fails open. The library already has a contract suite with stable rejection reasons.
- Decision: the decision is made only by `possessio-gate` or by `possessio-server` embedded in-process. Every proxy or gateway integration is an adapter that maps its request to the check API and applies the verdict, with no validation logic of its own. Every adapter and the gate pass the same contract (BK-X30). Four deployment profiles (sidecar, central, embedded, reverse proxy) share that core.
- Rejected alternatives: native plugins with their own validation per gateway (divergence, N security reviews); a Possessio-specific proxy replacing the organization's edge (adoption barrier, reinventing TLS termination); validating only in the backend (needs changes to the code we are trying not to touch).
- Consequences: one extra hop in profiles A and B (targets in architecture §5, to be measured); the gate becomes a tier-0 dependency, so it must fail closed and scale horizontally with a shared cache (BK-X5, BK-E44); a gateway upgrade reruns the contract (BK-E33).
