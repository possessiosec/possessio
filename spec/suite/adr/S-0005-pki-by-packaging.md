# S-0005 · PKI by packaging, two intermediates, CRL without IDP

**English** · [Português (Brasil)](S-0005-pki-by-packaging.pt-BR.md)

- Status: **accepted** by the maintainer on 2026-11-27 · proposed 2026-11-27
- Context: device mTLS needs short-lived certificates, overlap during CA rotation and a revocation list the edge accepts. BoringSSL-based edges reject every certificate when the CRL has an Issuing Distribution Point. Writing a CA is out of scope for a small project.
- Decision: package step-ca (default) or EJBCA (enterprise, with OCSP), with CA keys in HSM or KMS, a provisioner usable only by `possessio-enroll`, two device intermediates trusted in overlap, and a CRL without IDP. If the CA cannot omit IDP, `possessio-crl` builds the CRL and signs it with the same intermediate key through the same HSM/KMS (BK-A20..A25).
- Rejected alternatives: a Possessio CA (new cryptographic surface); re-signing the CA's CRL with another key (a second key that can revoke, and the edge would need to trust it); OCSP only (many edges do client OCSP poorly or not at all).
- Consequences: `possessio-crl` holds signing rights on the intermediate key and lives in the PKI zone; step-ca cannot omit IDP (it always adds a critical IDP; **verified** in its source on 2026-11-28), so `possessio-crl` is needed with step-ca and the CA's own CRL stays disabled.
