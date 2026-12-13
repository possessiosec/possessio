# S-0008 · Open core boundary

**English** · [Português (Brasil)](S-0008-open-core-boundary.pt-BR.md)

- Status: **replaced** by [S-0049](S-0049-agpl-and-activation.md) · accepted by the maintainer on 2026-11-27
- Context: the suite may fund itself with commercial gateway adapters and a console. If any security decision lived only in paid code, users of the free edition would get a weaker product and nobody outside could review the part that matters.
- Decision: open source (Apache 2.0): client SDKs, `possessio-server`, the gate, the contract suite, the Envoy, nginx and Kong adapters, `possessio-keycloak`, `possessio-enroll`, PKI packaging, the CLI and the backend verifier libraries. Commercial: adapters for commercial gateways (Apigee, Azure API Management and similar), the console (rollout dashboards, inventory, mode workflow with approvals) and support. Paid adapters contain no validation logic and pass the open contract.
- Rejected alternatives: paid validator features (security behind a paywall); everything free with no revenue path (sustainability risk for a security component).
- Consequences: the commercial repository depends on the open one, never the reverse; the trademark "Possessio" stays outside the license, as today.
