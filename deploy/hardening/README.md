<!-- Copyright 2026 Under Protection · SPDX-License-Identifier: AGPL-3.0-only -->
# Deployment hardening (S-0011)

**English** · [Português (Brasil)](README.pt-BR.md)

Reference implementation of [spec/suite/hardening.md](../../spec/suite/hardening.md) (BK-H10..H51); status per rule in
its §5. Scripts are bash 3.2, run from the repository root, exit 0 = ok and 1 = refusal.

| Path | What |
|---|---|
| `check-digests.sh` | Refuses tag-only image references in Dockerfiles (`FROM`, ARG resolved), Compose and Kubernetes (BK-H21). No network, no key |
| `check-runtime.sh` | Refuses a Compose service or Kubernetes workload without non-root, read-only root, `cap_drop ALL`, no-new-privileges and seccomp (BK-H11, BK-H12). No network, no key |
| `pin-digests.sh`, `images.lock` | Resolves tag → digest into the lockfile (`--check` detects moved tags, `--rewrite` applies it) (BK-H21, BK-H23) |
| `sign.sh`, `verify.sh`, `trust-policy.txt` | Image signing (cosign keyless, CycloneDX + SPDX SBOM, SLSA v1 provenance) and verification by policy (BK-H20, BK-H22). Pinned tool versions from `tools/ci/versions.env` |
| `images/` | Multi-stage Dockerfiles on Chainguard bases by digest, no shell, user 65532 (BK-H10) |
| `compose/` | Production profile and `start.sh`, which refuses tags and unverified images before `docker compose up` |
| `compose/rollover.sh` | Used by `start.sh`: replaces the gate, the WAF, the browser policy and Envoy side by side, and turns on the maintenance page when a component can only be replaced in place ([operations.md §13](../../spec/suite/operations.md)). `POSSESSIO_ROLLOVER=off` turns it off |
| `k8s/` | Kustomize base and production overlay: PodSecurity restricted, securityContext, SPIRE and Vault Agent sidecars, NetworkPolicy default-deny (BK-H51), Kyverno verifyImages and require-digest |
| `apparmor/`, `seccomp/` | `possessio-default` profile; edge profiles `possessio-envoy`, `possessio-waf` and seccomp `envoy.json`, `possessio-waf.json`, `possessio-gate.json` (BK-EX30, BK-EX31, BK-EX38) |
| `tetragon/` | `TracingPolicy` per component (`possessio-<component>-<reason>`), monitor and enforce (BK-H31) |
| `mtls/`, `spire/` | Internal mTLS (BK-H50): Redis, PostgreSQL and Envoy configuration, lab infrastructure CA, SPIRE example |
| `secrets/` | External Secrets, Vault Agent, Vault and KMS policies (BK-H40, BK-H41) |
| `host/` | Bottlerocket, Flatcar and CIS Level 2 checklist (BK-H30) |
| `test/` | `run.sh`: offline tests with cosign, syft, crane and docker stubs; `POSSESSIO_HARDENING_DOCKER=1` adds the Docker proofs |

```bash
deploy/hardening/test/run.sh
POSSESSIO_HARDENING_DOCKER=1 deploy/hardening/test/run.sh   # builds the gate image, real Redis and PostgreSQL over mTLS
deploy/hardening/check-digests.sh && deploy/hardening/check-runtime.sh
```

## Edge: TLS, sandbox and separate network (BK-EX20..EX37)

If a new network-packet exploit hits Envoy or Coraza, or a client presents a malicious certificate, the edge is
built so that the blast radius stays at the edge:

- **TLS** (`check-edge-tls.sh`, BK-EX20..EX23): client certificates validated only by the device CA with
  `max_verify_depth: 2`; TLS 1.2..1.3, ECDHE + AEAD suites only, closed lists of curves and signature algorithms
  (no SHA-1); header size/count and HTTP/2 stream limits; XFCC with `cert` and `uri` only. Envoy has no knob for the
  size of the received certificate: the ceiling is BoringSSL's default `max_cert_list` (100 KiB); the 4 KiB leaf
  limit is enforced by the gate.
- **Sandbox** (`check-edge-sandbox.sh`, BK-EX30, BK-EX31, BK-EX38): `seccomp/envoy.json`, `seccomp/possessio-waf.json`, `seccomp/possessio-gate.json`
  (default deny, minimal allowlist, explicit deny of ptrace, mount, unshare/setns, keyctl, bpf, perf_event_open,
  userfaultfd, io_uring, kexec, modules, process_vm_*; `clone` without namespace flags) and AppArmor
  `possessio-envoy`, `possessio-waf` (no exec, writes only to tmpfs, no raw/packet sockets). `execve` cannot be
  denied by seccomp without breaking the container start; AppArmor denies executing anything else.
- **Admission** (BK-EX32, BK-EX33): `check-runtime.sh` requires these profiles for envoy and waf in Compose and
  Kubernetes; Kyverno `possessio-edge-sandbox` refuses edge pods without them.
- **Network** (`check-edge-isolation.sh`, BK-EX34..EX37): Compose networks `public`, `edge` (internal: envoy, waf,
  one leg of the gate) and `core` (internal: gate, Redis, PostgreSQL); NetworkPolicies give envoy/waf egress only to
  gate, waf, the public login/enrollment routes, backend and DNS, and Redis/PostgreSQL/CA ingress never from the edge.

**Proven in the S-0040 homologation (2026-11-29, Ubuntu 22.04, kernel 5.15):** the three AppArmor profiles load in
enforce, and Envoy and the WAF start with their seccomp profiles (the WAF one needed `statx` and `openat2`); see
[deploy/container](../container/README.md). Earlier note, kept for other kernels: Run both on a Linux host before
enforcing: `docker run --rm --network none --security-opt seccomp=deploy/hardening/seccomp/envoy.json
envoyproxy/envoy:<tag> --version`, AppArmor in complain mode first. The possessio-waf has no TLS listener yet, so
the Envoy → WAF hop is plaintext h2 inside the internal network. The Kubernetes Envoy config is generated by the
CLI (`possessio init`) and is not in this directory: check it with `check-edge-tls.sh -`.
