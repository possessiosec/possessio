# S-0011 · Deployment hardening by default; runtime shielding optional

**English** · [Português (Brasil)](S-0011-deployment-hardening.pt-BR.md)

- Status: **accepted** by the maintainer on 2026-11-27 · proposed 2026-11-27
- Context: the suite's services are tier-0 (assertion keys, registry writes, certificate issuance). The lab runs images by moving tags, as root, with writable filesystems. New runtime shielding projects (Shirudo, eBPF on Tetragon) promise to block exploits until a patch lands, but are new and need privileged agents.
- Decision: harden by default rather than by documentation, with these choices (all variant A, the most secure that stays practical):
  1. Images on Chainguard or Wolfi bases, no shell or package manager (BK-H10).
  2. Non-root, read-only root filesystem, no capabilities, seccomp `RuntimeDefault`, AppArmor or SELinux (BK-H11).
  3. Immutable hosts (Bottlerocket, Flatcar, Talos); RHEL or Ubuntu at CIS Level 2 as the supported alternative (BK-H30).
  4. cosign keyless signatures, SBOM, SLSA Build Level 3 provenance, admission that blocks unsigned images (Kyverno or policy-controller) (BK-H20..H23).
  5. CA and gate keys in HSM or KMS; other secrets from External Secrets or Vault, short-lived, never in env or images (BK-H40, BK-H41).
  6. Runtime detection with Tetragon; Falco accepted where already in use (BK-H31).
  7. Runtime shielding such as Shirudo as an optional future integration, detected by `doctor` (BK-H33).
  8. mTLS on every internal hop (SPIFFE/SPIRE or the infrastructure CA), default-deny network policy with minimal egress (BK-H50, BK-H51).
  The wizard installs the latest stable versions, verified and pinned in a lockfile ([cli.md §4](../cli.md#4-versions-and-updates)).
- Rejected alternatives: a dedicated hardened distribution for the suite (more to maintain, does not fit managed platforms, and does not solve image provenance); making Shirudo mandatory (immature, privileged agent on every node, excludes managed services); hardening guidance only in docs (defaults are what ships).
- Amended by S-0053: on the edge and gate machine a protected base is required (Shirudo full, Tetragon provisional); item 7 and the rejected alternative "making Shirudo mandatory" no longer apply there.
- Amended by S-0012 (2026-11-27): verified updates may be applied automatically through the controlled rollout of S-0012 instead of only by hand.
- Implemented on 2026-11-29: reference in `deploy/hardening/`, `go/keys`, the gate mTLS and `possessio doctor`; status of each BK-H in [hardening.md §5](../hardening.md#5-implementation-status-2026-11-29).
- Consequences: images and charts are part of the security surface and of the release pipeline from M1; operators on managed platforms get the same guarantees except runtime agents; the lab moves to digests.
