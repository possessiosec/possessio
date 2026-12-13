# S-0010 · Envoy as the reference proxy; nginx and Kong as adapters

**English** · [Português (Brasil)](S-0010-envoy-reference-proxy.pt-BR.md)

- Status: **accepted** by the maintainer on 2026-11-27 · proposed 2026-11-27
- Context: the suite must recommend one proxy for deployments that have none, and integrate with the ones that exist. Envoy has a decision API (`ext_authz`) that keeps validation out of the proxy process, native XFCC with sanitization (`SANITIZE_SET`), certificate rotation without restart (SDS) and the BoringSSL behavior already tested in the lab. nginx can delegate the decision with `auth_request`, but certificate forwarding and header sanitization are configuration the operator writes by hand, and a native module would mean C code in the data path.
- Decision: Envoy is the reference proxy and the wizard's default when no proxy exists (BK-E49, BK-L18). nginx and Kong are supported as adapters calling the check API, with no native module. Neither is "more secure" by itself; Envoy has fewer hand-written security-relevant settings for this use, and `doctor` checks the ones nginx needs.
- Rejected alternatives: an nginx C module (memory-unsafe code in the data path, rebuilds per nginx version); a Possessio-specific proxy (reinventing TLS termination); no recommendation (every deployment different, harder to review).
- Consequences: the lab, `init --profile lab` and the reference docs use Envoy; nginx adapters get their own contract cases for header stripping and `auth_request` failure behavior.
