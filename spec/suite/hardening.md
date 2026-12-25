# Deployment hardening

**English** · [Português (Brasil)](hardening.pt-BR.md)

> Draft 0.2.0 · 2026-11-29 · reference implementation in [`deploy/hardening/`](../../deploy/hardening/README.md) (status in §5). Decision: [S-0011](adr/S-0011-deployment-hardening.md).

## 1. Why

The gate, the enrollment service and the PKI are now tier-0: whoever runs code inside them can mint context assertions, change device state or issue certificates. Their libraries can be correct and the deployment still lose to a mutable image tag, a container running as root, or an exploit in a dependency that nobody notices at runtime. The lab uses moving tags today; the suite must not ship that way.

## 2. Requirements (`BK-H`)

### Images

| ID | Rule |
|---|---|
| BK-H10 | Every suite image is built on Chainguard or Wolfi bases (distroless acceptable), with no shell or package manager in the runtime image. |
| BK-H11 | Containers run as a non-root user, with a read-only root filesystem, all Linux capabilities dropped (only `NET_BIND_SERVICE` where a port below 1024 is unavoidable), `no-new-privileges`, seccomp `RuntimeDefault` or stricter, and an AppArmor or SELinux profile. |
| BK-H12 | Generated Compose files and Helm charts set BK-H11 by default; `doctor` reports any suite container that runs without it (BK-L20). |

### Supply chain

| ID | Rule |
|---|---|
| BK-H20 | Every image and binary is signed with Sigstore cosign keyless (the project's CI identity), with an SBOM (SPDX or CycloneDX) and SLSA Build Level 3 provenance attached as attestations. |
| BK-H21 | Every deployment references images by digest, never by tag; `init` resolves digests and `doctor` rejects a tag-only reference. |
| BK-H22 | The cluster or host verifies signatures and provenance before running an image (Kyverno or Sigstore policy-controller admission in Kubernetes, `cosign verify` in the Compose start script). The signature must be in the transparency log and have its time proved, by the log entry or by a signed timestamp; without either it is refused. Unsigned or unverifiable images do not start in the production profile. |
| BK-H23 | Third-party images the suite deploys (Envoy, Keycloak, step-ca, Redis, PostgreSQL) are pinned by digest from their official publishers, scanned with blocking SCA, and updated through the same pipeline. |
| BK-H24 | Every pinned Envoy (production, Kubernetes, labs, validation tools) is at or above the floor of its line with the fixes for public critical flaws (1.36.12 for the libbrotlidec flaw CVE-2026-111497), never a `-latest` tag, and no configuration enables an HTTP decompressor filter (ST-743). |

### Host and runtime

| ID | Rule |
|---|---|
| BK-H30 | Hosts use a container-optimized immutable OS (Bottlerocket, Flatcar or Talos). RHEL or Ubuntu hardened to CIS Level 2 is the supported alternative. |
| BK-H31 | Runtime detection with Tetragon is recommended (Falco accepted where the organization already runs it); the suite ships rules for its own processes: unexpected process execution, writes outside the allowed volumes, outbound connections other than Redis, PostgreSQL, KMS, JWKS and the backend. |
| BK-H32 | The gate, the enrollment service and the CA run on separate nodes or node pools from the legacy workload where the platform allows it, and network policy limits each to the peers in [architecture.md §6](architecture.md#6-trust-boundaries). |
| BK-H33 | On the edge and gate machine a protected base is **required** (S-0053): Shirudo with the suite's upatches (full) or Tetragon with the suite's policies (provisional). Rules in [protected-base.md](protected-base.md) (`BK-PB*`). Elsewhere runtime shielding stays optional. |

### Secrets and internal traffic

| ID | Rule |
|---|---|
| BK-H40 | CA keys, the gate assertion key, the edge assertion key and nonce HMAC keys live in an HSM or KMS and are used there; they are never exported. |
| BK-H41 | Other secrets (database, Redis, IdP client credentials, webhook keys) come from External Secrets or Vault, short-lived and rotated; never in environment variables, image layers, Compose files or Git. |
| BK-H50 | Every internal hop is mTLS (SPIFFE/SPIRE identities, or certificates from the infrastructure CA of BK-A26). |
| BK-H51 | Network policy denies by default; each service gets ingress only from its callers and egress only to the peers it needs (Redis, PostgreSQL, KMS, JWKS, backend). |

## 3. Shirudo, in short

Verified against the project's own documentation (README, FAQ and system requirements at docs.shirudo.dev): open
source (BSD-2-Clause), from OpenAI with Cisco, described as a rewrite of Tetragon; no agent and no listening port,
only one-shot commands and systemd timers; "upatches" are signed BPF programs (ML-DSA-87) loaded over a BPF keyring
sealed at boot and attested with the TPM. It needs a kernel with the signed BPF loader ABI and the project's patches,
TPM 2.0 (a software TPM in a VM), a UKI under Secure Boot and systemd 256 or newer; no distribution kernel qualifies
yet, and the project says it is not yet for production. It refuses unsigned BPF loads, so Cilium, Falco or a
standalone Tetragon do not run alongside it.

How the suite uses it: S-0053 makes a protected base mandatory on the edge and gate machine, with Shirudo as the full
base and Tetragon as the provisional one until Shirudo runs on distribution kernels
([protected-base.md](protected-base.md)).

## 4. Acceptance criteria

1. `doctor` fails on a suite container running as root or with a writable root filesystem (BK-H11, BK-H12).
2. A production stack refuses to start an image referenced by tag or without a valid signature (BK-H21, BK-H22).
3. Every release has signature, SBOM and provenance that verify with `cosign verify-attestation` (BK-H20).
4. A shell spawned inside the gate container raises a runtime alert with the shipped rules (BK-H31).

## 5. Implementation status (2026-11-29)

**Implemented** = code or configuration with tests in this repository; **partial** = part of the rule is enforced and
the rest depends on the platform or is missing; **doc** = reference configuration or checklist, not exercised by tests.
Tests: `deploy/hardening/test/run.sh` (offline, stubs), with `POSSESSIO_HARDENING_DOCKER=1` for the Docker proofs.

| ID | Status | Where | What is still missing |
|---|---|---|---|
| BK-H10 | implemented | `deploy/hardening/images/` (gate on `chainguard/static`, Keycloak and CLI on `chainguard/jre`), `images.lock` | The gate image is built and proven in the tests (no `sh`, user 65532, read-only); the Keycloak image was built and started by hand (no `sh`, 65532, read-only, provider loaded) but is not in the automated tests; JVM service and CLI images not built; enroll, pki and updater are libraries without a process yet |
| BK-H11 | implemented | `compose/compose.production.yaml`, `k8s/base/`, `apparmor/possessio-default`, `check-runtime.sh` | AppArmor profile not loaded on a real host in the tests; Bottlerocket uses SELinux instead |
| BK-H12 | implemented | `check-runtime.sh`; `possessio doctor` (`container.*` from the compose, `running.*` from `docker inspect` with `--inspect` or `--probe`) | Kubernetes pods are checked from manifests, not from the live API |
| BK-H20 | partial | `sign.sh` (cosign keyless, CycloneDX and SPDX SBOM with syft, SLSA v1 provenance with `cosign attest`) | Proven with stubs only (no OIDC identity offline); SLSA Build L3 depends on the hosted, isolated CI builder |
| BK-H21 | implemented | `check-digests.sh`, `pin-digests.sh`, `images.lock`; Kyverno `possessio-require-digest`; `doctor` (`images.digest`, `running.image-digest`) | — |
| BK-H22 | implemented | `verify.sh` + `trust-policy.txt`, `compose/start.sh` (nothing starts unverified); Kyverno `possessio-verify-images` | Kyverno policies not applied to a live cluster in the tests; verify proven with stubs |
| BK-H23 | partial | Third-party images by digest in `images.lock`; `pin-digests.sh --check` detects moved tags | Envoy, Keycloak, step-ca, SPIRE and Vault images are `digest-pinned` (their publishers do not sign with cosign); blocking SCA lives in the CI lane |
| BK-H24 | implemented | `deploy/hardening/test/envoy-pin.test.sh`: Envoy 1.36.13 in `images.lock`, Compose, Kubernetes, labs and `tools/edge/validate.sh`; no decompressor filter | — |
| BK-H30 | doc | `host/bottlerocket.toml`, `host/flatcar.bu`, `host/cis-level2.md` | Not executed; Talos not covered |
| BK-H31 | implemented | `tetragon/` (32 `TracingPolicy` per mode, `possessio-<component>-<reason>`, monitor and enforce), export values | Not loaded into a real Tetragon in the tests; Falco rules not shipped |
| BK-H32 | partial | `nodeSelector`/`tolerations` `possessio/pool: tier0`, Bottlerocket taints, per-peer NetworkPolicy | Node pool creation is the platform's |
| BK-H33 | implemented | `doctor` reports Shirudo (`runtime.shirudo`); `install.sh` requires the protected base (S-0053) | See each BK-PB in protected-base.md §6 |
| BK-H40 | implemented | `go/keys`: `Signer` with file (lab only), AWS KMS (SigV4) and Vault Transit; `server.AssertionKey.Signer`; KMS and Vault policies in `secrets/` | Tested with fake KMS and Vault servers; PKCS#11 is refused (needs cgo); CA keys in KMS are step-ca configuration (doc) |
| BK-H41 | implemented | `keys.ReadSecret`, `*_FILE` variables (password in URL refused in production), `secrets/externalsecret.yaml`, `secrets/vault-agent.hcl` | External Secrets and Vault Agent not run in the tests |
| BK-H50 | implemented | gate: Redis `rediss://` with ACL user and client certificate, PostgreSQL `verify-full` with client certificate, `ext_authz` over mTLS with the edge known by its SPIFFE ID; refuses plaintext in production. `mtls/` (Redis, PostgreSQL, Envoy, `lab-ca.sh`), `spire/` | Proven in Docker against Redis 8 and PostgreSQL; enroll↔pki is configuration only (`spire/step-ca-enroll.md`) |
| BK-H51 | implemented | `k8s/base/networkpolicies.yaml` (default deny, DNS, ingress and egress per peer of §6), `networkpolicies-data.yaml` | CIDRs are examples; not applied to a live cluster in the tests |

Acceptance criteria (§4): 1 is covered by `ContainerDoctorTest` and by a real container (`doctor --inspect`);
2 by `start.test.sh` (tag and unsigned image refused, nothing starts) and the Kyverno policies; 3 needs the forge
(keyless identity) and was proven with stubs only; 4 by `possessio-gate-exec` (monitor) without a live Tetragon run.
