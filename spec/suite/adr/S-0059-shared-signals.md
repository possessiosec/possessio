# S-0059 · Shared Signals (CAEP) to the customer's identity provider

**English** · [Português (Brasil)](S-0059-shared-signals.pt-BR.md)

- Status: **proposed**
- Context: revoking a device stops it at the gate, but sessions and refresh tokens issued by the customer's identity provider live on. OpenID SSF 1.0 and CAEP 1.0 define how a service tells the identity provider. Details: [shared-signals.md](../shared-signals.md).
- Decision: `possessio-enroll` gets an optional transmitter (`go/ssf`) that implements the registry notifier: revocation sends CAEP `session-revoked`, enrollment sends `credential-change` (`create`). SETs are signed ES256 with a `go/keys` key and pushed (RFC 8935) from a bounded background queue, `https` only, no redirects, retries with backoff (BK-SSF01..SSF07). Off without configuration.
- Rejected alternatives: calling each identity provider's proprietary revocation API (one integration per vendor, credentials with wide rights); having the gate send the events (the gate is on the request path and should not call out); including device data in the event (reveals what devices a user has, not needed by the identity provider).
- Consequences: one more optional outbound destination for `possessio-enroll`, which must be allowed in the egress policy; two read-only paths on its public listener.
- Open question for the maintainer: none for this change. Receiving events from the identity provider (for example, its own session revocations ending device sessions) is a later decision.
