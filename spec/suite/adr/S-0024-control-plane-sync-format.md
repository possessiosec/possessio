# S-0024 · Control plane sync: JWS in general serialization, delegation from a pinned root, floor in the gate

**English** · [Português (Brasil)](S-0024-control-plane-sync-format.pt-BR.md)

- Status: **accepted** by the maintainer on 2026-11-29 as written · proposed 2026-11-28, applied in the implementation of [control-plane-sync.md](../control-plane-sync.md) (M7) as the most conservative option of each choice
- Context: BK-R11 allowed "JWS ES256 or COSE" and left open how a signing key chains to the pinned root and where the local floor of BK-R14 lives. The implementation needed an answer to each before a contract case could be written.

## Decisions

1. **JWS ES256, not COSE.** Every component of the suite already verifies ES256 JWS (DPoP, tokens, `Possessio-Context`, guard bundles) with its own strict parser; none parses CBOR. COSE would add a parser to the tier-0 process for no gain in strength.
2. **General JSON serialization (RFC 7515 §7.2.1).** The control plane signature and the local second signature cover the same payload bytes, so the second party signs exactly what the first one signed, and adding it never touches the payload.
3. **Canonical payload (RFC 8785 restricted).** The digest, the idempotence check and the agreement between the gate and the CLI rest on one byte form. Restricting to ASCII names and safe integers removes the two places where JCS implementations differ (UTF-16 ordering, number formatting).
4. **Delegation signed by the pinned root, not X.509.** A short JWS from the root names the control plane key, the organization and a validity window. The verifier needs no certificate path building, no name constraints and no revocation of its own; a delegation expires, and a new one costs one signature by the root.
5. **The floor lives in the gate's configuration.** Pinned roots, second signers (never a root), the grace cap and the clock skew are local; nothing in a bundle can change them. The organization comes from the gate's client certificate, never from the bundle or the request.
6. **What counts as loosening is wider than routes.** Besides mode and proofs, a new device CA or IdP key is a loosening: with one signature it would let a compromised control plane mint certificates or tokens for any user (ST-171). Anti-downgrade cannot be turned off with any number of signatures.
7. **No rollback by republishing.** A bundle with a lower version is refused, so going back means signing the next version with the previous policy. `possessio-updater` halts and pages instead of republishing.

## Consequences

- IdP key rotation through the bundle needs the local second signature; a deployment that rotates often can keep `jwks` out of the bundle and use `token.jwksUri`.
- Two implementations of the verifier (in the gate and in the CLI) stay equal only through the contract cases; both run them.
- Residual: deleting the gate's state directory resets the rollback floor to the local configuration (ST-170).
