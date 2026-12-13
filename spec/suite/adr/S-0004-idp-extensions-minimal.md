# S-0004 · Minimal IdP extensions; certificate from a signed edge assertion

**English** · [Português (Brasil)](S-0004-idp-extensions-minimal.pt-BR.md)

- Status: **accepted** by the maintainer on 2026-11-27 · proposed 2026-11-27
- Context: Keycloak reads the client certificate from raw headers written by a proxy, and issues certificate-bound tokens for whatever certificate the header carries; it does not read XFCC. Code inside the IdP runs with the IdP's privileges.
- Decision: `possessio-keycloak` ships four small, separately enabled pieces: an X.509 lookup provider that only accepts a certificate inside a JWS signed by the edge or gate (BK-I10..I13); a client policy executor that checks device binding on `/token` and issues an enrollment-only scope to unknown keys (BK-I20..I23); a passkey authenticator that wraps Keycloak's WebAuthn and binds the code to `dpop_jkt` (BK-I30..I33); and revocation events in both directions (BK-I40..I42). Enrollment stays outside the IdP. Other IdPs come later, as capabilities allow.
- Rejected alternatives: enrollment and CA calls inside Keycloak (enlarges the IdP's attack surface and couples upgrades); relying on Keycloak's certificate-bound tokens (all-or-nothing per client, no `cnf.jkt` together); a fork of Keycloak.
- Consequences: one more signing key (the edge assertion key) in the inventory; a compatibility matrix per Keycloak release; IdPs without hooks get binding only at the gate.
