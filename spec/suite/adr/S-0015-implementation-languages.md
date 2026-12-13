# S-0015 · Implementation languages: Go for the suite's server side; the JVM only for integration with JVM platforms

**English** · [Português (Brasil)](S-0015-implementation-languages.pt-BR.md)

- Status: **accepted** by the maintainer on 2026-11-28, with the conditions of §9; measurement in §13; PKI, CRL and enrollment in §14.
- Context: the suite's server side decides on every request (gate, validator, DBSC, guard, deceive), runs on the
  customer's legacy host (`possessio-sensor`), issues and revokes device certificates (PKI and enrollment) and has to
  fit into JVM platforms the bank already runs (Keycloak, JVM gateways). The maintainer's criteria are security,
  performance, auditability, integration with other security components and maintainability, and the sensor must run
  on old hosts such as CentOS 6 and Ubuntu 12.04, with the goal of covering at least 70 % of server operating systems in
  use.
- Decision: **Go** for everything in the request path (gate, validator, DBSC, guard, deceive, passkey server), for
  `possessio-sensor`, PKI, CRL and enrollment. The **JVM** comes in only where the customer's platform requires it: the
  Keycloak providers (with the passkey verifier the authenticator uses) and the validation library and the
  `possessio-context` verifier embeddable in JVM backends and gateways.

The latency, memory and start-up figures quoted here come from the measurement in §13. Every other number is an
expectation and is marked as such.

## 1. What the suite's server side has to do

| Component | Role | Where it runs |
|---|---|---|
| `possessio-gate` | Decision service: `ext_authz` v3 over gRPC, HTTP check API, Redis, PostgreSQL | Next to each legacy service (profile A) or at the edge |
| `possessio-server` | DPoP validator, bindings, nonce, XFCC, mode rule | Inside the gate; also embedded in JVM backends |
| `possessio-dbsc`, `possessio-guard`, `possessio-deceive` | DBSC session, contracts and virtual patches, diversion to the deception zone | Inside the gate process (S-0009, S-0013, S-0014) |
| `possessio-passkey-server` | Step-up verifier | Inside the gate; also in the Keycloak authenticator |
| `possessio-pki`, `possessio-crl`, `possessio-enroll` | Certificate profile, CRL without IDP, enrollment and registry | Own service, next to the gate |
| `possessio-sensor` | Logs, file integrity, containment | On the customer's legacy host |
| `possessio-keycloak` | IdP providers | Inside Keycloak |
| `possessio-context` | `Possessio-Context` verifier in the backend | In the customer's backend |

Conformance is language-neutral: `spec/contract/validator-cases.json` and `spec/contract/gate-cases.json` run against
any implementation through a line adapter on stdin/stdout (`tools/contract/run.ts`), and `spec/vectors/vectors.json` is
shared by the SDKs and the server.

## 2. Costs that weigh on the request path

- **Size per sidecar.** Profile A puts a gate next to every legacy service; resident memory and start-up time count
  per instance.
- **A cold instance is routine.** S-0012 replaces gates continuously with a latency-gated canary.
- **Trusted base.** A static binary on a `static` base, with no shell and no libc and a small, stable set of system
  calls, is what allows the strictest runtime policies of S-0011 (BK-H11, BK-H31). A runtime with a JIT needs memory
  that is writable and then executable.
- **Dependencies.** The tier-0 process should carry as few third-party dependencies as possible.

## 3. The languages against the criteria

| Criterion | Go | Rust | Python |
|---|---|---|---|
| Memory safety | Yes (a data race can break it; `-race` in CI) | Yes, including data races; `unsafe` is searchable | Yes |
| Typical failure | Ignored error, nil dereference (panic), permissive `encoding/json` | Panics; logic errors | Runtime type errors; dependency confusion |
| Hot-path latency | Meets the target; GC pauses below 1 ms; no warm-up | Best tail latency; no GC | Does not meet it reliably (interpreter, GIL) |
| Start-up and memory | Milliseconds, tens of MB | Milliseconds, a few MB | Hundreds of ms, tens of MB |
| Cryptography and FIPS | Standard library, audited; native FIPS 140-3 module since Go 1.24, no cgo (validation status **not verified**); PKCS#11 needs cgo | `rustls` with `aws-lc-rs` (FIPS build exists) or `ring` | OpenSSL bindings |
| Supply chain | Checksum database and `go.sum` by default, vendoring, `govulncheck` with reachability; standard library first | `Cargo.lock`, `cargo-vet`, `cargo-deny`; trees of hundreds of crates for gRPC | PyPI; the weakest of the three |
| Reproducible build, SBOM, SLSA | Direct (`-trimpath`, build info embedded in the binary) | Direct | Hard for a frozen runtime |
| Auditability | Small language, one formatting, little magic; quick to read for an outside auditor | Harder to read for an auditor who does not write Rust | Dynamic typing hides contracts |
| Envoy `ext_authz` and `ext_proc` | `go-control-plane` is Envoy's own Go API | Community crates over `tonic` | Possible; not for the hot path |
| step-ca, Sigstore, SPIFFE, Kubernetes, OCI | The reference implementations are Go | Partial | Partial |
| RE2 patterns and CEL with static cost (BK-G11) | `regexp` is RE2 by construction; `cel-go` is the reference CEL, with a compile-time cost estimator | The `regex` crate is linear; CEL crates are new | Bindings |
| Keycloak, JVM gateways | Impossible in process | Impossible in process | Impossible in process |
| Maintainers in Brazil (judgement, not surveyed) | Common in fintechs and infrastructure teams | Scarce and expensive | Plenty, but not for this kind of code |

Rust would be the strongest choice for the gate on security and tail latency alone. It is not recommended because the
gate's cost is dominated by one signature check and one cache lookup, so the gain over Go is small (§13), and the cost
is real: few maintainers, a slower road to an audit by a bank's team and a dependency tree an order of magnitude larger
for gRPC.

The last row of the table is the reason for the JVM integration: a Keycloak provider and a filter inside a JVM gateway
exist only inside the JVM.

## 4. `possessio-sensor` and legacy hosts

The guard specification already says that file hashes and FIM need an agent on the backend host (BK-G53, research item
R3). That agent is `possessio-sensor`, the only module that runs on the legacy server. From each toolchain's release
notes, **to be confirmed on real virtual machines**:

| | CentOS 6 (kernel 2.6.32, glibc 2.12) | Ubuntu 12.04 (kernel 3.2, glibc 2.15) |
|---|---|---|
| Go, static (`CGO_ENABLED=0`, no libc) | Only up to **Go 1.23**; Go 1.24 onwards requires kernel 3.2. Go 1.23 left upstream support in August 2025 | **Current Go works** (minimum kernel 3.2) |
| Rust, static with musl | Only up to Rust 1.63 (2022); later versions require kernel 3.2 | Current Rust works with the musl target; the glibc target does not (needs 2.17) |
| Runtimes that need glibc 2.17 | Do not run | Do not run |
| Python | System Python 2.6.6 with OpenSSL 1.0.1e: no SNI, no control over TLS 1.2, no TLS 1.3 | System Python 2.7.3: same limits; both unsupported |
| eBPF, Tetragon | Not available | Not available (kernel 3.2 predates eBPF) |
| seccomp filter, containers | Not available (the seccomp filter came in 3.5) | Not available |
| What replaces Tetragon | `inotify` for change events, `auditd` watch rules for who changed what, a periodic full hash scan as the source of truth | The same, plus `fanotify` |

Consequences for the design:

1. **Only a static binary is viable on these hosts, and Go is the practical one.** It carries its own TLS 1.3 stack, so
   the sensor does not depend on the host's OpenSSL 1.0.1, and it needs no installed runtime.
2. **Lean sensor, analysis elsewhere.** The sensor follows logs, watches and hashes files and sends both over outbound
   mTLS only to a collector on a supported host. Evaluating the content of the web server's files (web shell detection,
   difference against the release manifest of BK-G50) runs on the collector.
3. **One source tree, three build tiers; never one frozen toolchain for all.** Go 1.20 is the last version that supports
   both kernel 2.6.32 and Windows 7 / Server 2008 R2 / 2012, and it left upstream support in 2023. Pinning the whole
   sensor to it would put every host, including the supported majority, on a standard library without fixes.

   | Tier | Toolchain | Covers | Support |
   |---|---|---|---|
   | `modern` | Current Go, updated every release | Linux with kernel 3.2 or newer (Ubuntu 12.04 included), Windows 10 / Server 2016 or newer | full |
   | `legacy-linux` | last Go for kernel 2.6.32 (1.23.x) | CentOS / RHEL 6 | best effort |
   | `legacy-windows` | last Go for Windows 7 / Server 2008 R2 / 2012 (1.20.x) | those Windows versions | best effort |

   The code declares `go 1.20` in `go.mod` and uses only the standard library, so the same code builds on all three tiers
   (no `slices`, `maps`, `log/slog`, range over integers or other later additions outside build-tagged files). A legacy
   binary only collects, hashes and sends; it only makes outbound mTLS to a key-pinned collector.
4. **Agentless alternative for 2.6.32:** the collector pulls files and logs over SSH and the host forwards `auditd` and
   `rsyslog` natively. FIM becomes a periodic scan instead of events, and OpenSSH 5.3 needs legacy algorithms enabled on
   the collector side.
5. **What the sensor is worth.** These systems no longer receive security fixes. Root on the host can blind or forge
   the sensor, and none of the container hardening of S-0011 applies there. Its reports are detection signals and input
   to proposals; a silent sensor is never evidence of a healthy host, and no gate decision loosens because of it.
6. **The proxy and the gate do not go on these hosts.** Official Envoy builds are not expected to run there (**not
   verified**). Legacy hosts are served by profile B or by a gate on a supported host in front; the gate could still run
   on Ubuntu 12.04 if needed.

## 5. Decision per component

| Component | Language | Why |
|---|---|---|
| `possessio-gate` (`ext_authz`, `ext_proc`, HTTP check) | **Go** | Size per sidecar, no warm-up under continuous update, static image for S-0011, Envoy's own Go API (§13) |
| `possessio-server` (validator) | **Go** in the gate | Runs in the gate process; the 58 validator cases and the shared vectors are the acceptance test |
| `possessio-dbsc` | **Go** | Terminated at the gate (S-0009); runs in the gate process |
| `possessio-guard` | **Go** | Runs in the gate's decision core (S-0014); RE2 and CEL with a compile-time cost limit are native in Go |
| `possessio-deceive` | **Go** | The diversion decision runs in the gate; the tarpit holds many slow connections, which is cheap with goroutines |
| `possessio-passkey-server` | **Go** in the gate | The step-up module uses the Go version in process |
| `possessio-sensor` and its collector | **Go**, static, standard library only, three build tiers | The only option that runs on the legacy hosts (§4) |
| `possessio-pki`, `possessio-crl`, `possessio-enroll` | **Go** (§14) | One runtime on the suite's server outside Keycloak; the registry is read by the gate; the intermediate key signs through `crypto.Signer` over the KMS or network HSM API |
| JVM integration: `possessio-keycloak`, the authenticator's passkey verifier, the embeddable validation library and `possessio-context` | **JVM** (required) | The Keycloak SPI and JVM gateways and backends only accept code that runs on the JVM (§3, last row) |

The rule behind the table: whatever runs in the request path, on the customer's host or talks mostly to the
cloud-native ecosystem is Go; whatever has to live inside one of the bank's JVM platforms comes in as JVM integration,
with the same contract cases and vectors.

The operator tools that are not in the request path (the `possessio` CLI, the updater and the guard authoring tools)
follow their own specifications (`cli.md`, `continuous-update.md`, `guard.md`) and ship as a signed artifact per
platform.

## 6. Permanent cost

The DPoP validator and the passkey verifier exist twice: in the gate and in the JVM integration. It is the same duty
the project already has between the Swift and Kotlin SDKs, and the contract suite carries it. Guard, deceive and DBSC
exist once.

## 7. Risks and controls

| Risk | Control |
|---|---|
| The gate's validator and the JVM integration's diverge (a parser difference is the classic bypass) | Contract cases and vectors must pass identically on both; differential fuzzing in CI, same input, same outcome and same reason |
| `encoding/json` accepts duplicate keys, matches field names case-insensitively and tolerates invalid UTF-8 | Own strict parser (`go/jsonstrict`); `encoding/json` banned by lint on security inputs |
| A panic or an ignored error becomes a fail-open | Recovery at the decision boundary returns deny; `errcheck`, `staticcheck`, exhaustive switches on decision types; `-race` in CI |
| Dependencies enter a process that had none | Allow list: gRPC, protobuf, Envoy API types, `cel-go`, `pgx`; vendored; counted and reviewed on every update; `govulncheck` blocking |
| PKCS#11 needs cgo | The gate, the CRL and the step-ca provisioner sign through a KMS API (`crypto.Signer`), no cgo; a PKCS#11-only HSM needs a KMS proxy in front (§14) |
| Frozen toolchains in the sensor's legacy tiers | Limits and disclosure of §4, item 3; the `modern` tier is the default and the only one with full support |

## 8. Discarded variants

- **Rust in the gate and the sensor.** Best security and tail latency; the slowest to staff and audit; larger
  dependency tree; CentOS 6 support no better than Go's.
- **Rust only in the gate process, Go elsewhere.** Puts the strongest compile-time guarantees where untrusted input is
  interpreted, but "only the gate" is DBSC, guard and deceive together (about 13,000 lines, not 3,000), adds a third
  server language in a small team, needs CEL with a compile-time cost limit (whether any crate has it is **not
  verified**) and a tree of hundreds of crates for gRPC, Redis, PostgreSQL and KMS. Port and review expected slower
  (**estimate**).

## 9. Conditions

1. **Measurement.** The gate passes every contract case (validator and gate) and vector through the neutral runner and
   is measured in the lab (`deploy/lab/bench`): added latency at p50, p99 and p99.9, time from start to the first
   correct decision, memory (§13).
2. **Neutral cases first.** The guard (GT-01 to GT-25), deceive and DBSC tests exist as JSON cases, as the validator and
   passkey do.
3. **Legacy hosts.** The sensor's `modern` binary is run on an Ubuntu 12.04 and a CentOS 6 virtual machine, and each
   legacy tier on its target. The 70 % goal is checked against a dated market share source chosen in the sensor
   specification; none of those numbers was verified here.
4. The controls of §7 are in CI.

## 10. Rejected alternatives

- Python in any shipped component (§3).
- Pinning the whole sensor to Go 1.20 so one binary covers every host (§4, item 3).
- A component in C or C++, including a C sensor for kernel 2.6.32: memory-unsafe code on the hosts least able to
  contain it (same reasoning as S-0010).
- A runtime installed on the legacy host just for the sensor: one more language tier, on a runtime without fixes.
- Keeping guard, deceive and DBSC in two languages.

## 11. Consequences

- The release pipeline has a Go toolchain pinned by digest (S-0011), and the server code lives in `go/`.
- The JVM integration lives in `java/` and runs the same contract cases and vectors.
- `possessio-sensor` has its own specification and threats (trust in sensor reports, updates on hosts without a
  signing tool, the privilege `auditd` needs, the frozen toolchains of the legacy tiers).
- The Lean statements do not change.

## 12. Not verified

- Every latency, memory and start-up figure outside §13; the figures of §13 come from a cloud x86-64 VM with 4 vCPU,
  not the bank's hardware.
- Differential fuzzing between the gate's validator and the JVM integration's (§7).
- The FIPS 140-3 validation status of Go's native module.
- The market share of server operating systems and, therefore, which tiers the 70 % goal needs.
- The minimum kernel and Windows version of the Go releases current at implementation time, and the last Go release
  for each legacy target; how current Go behaves on the RHEL 6 kernel; `fanotify` on RHEL 6.
- Envoy on the legacy hosts.

## 13. Measurement (2026-11-28)

Lab (`deploy/lab/bench`): a cloud x86-64 VM, 4 vCPU, Docker; Envoy 1.36.2 (`--concurrency 2`), Redis 7.4, PostgreSQL
17, the echo backend. 20,000 measured requests per row after warm-up, one sequential connection unless stated. The
*allowed* path is the whole decision of the `dpop+device` route: ES256 proof with `ath`, ES256 access token,
anti-downgrade, registry lookup, `SET NX` in Redis, synchronous INSERT of the observation in PostgreSQL, ES256
assertion. Latencies in ms.

| | Go | Rust (minimal implementation, for measurement only) |
|---|---|---|
| Gate alone (gRPC), allowed, p50 / p99 / p99.9 | 1.01 / 1.70 / 3.59 | 1.04 / 1.76 / 3.64 |
| Gate alone (gRPC), refusal without a token, p50 / p99 | 0.15 / 0.33 | 0.11 / 0.24 |
| Added by `ext_authz` through Envoy, allowed (8080 − 8082 per percentile), p50 / p99 / p99.9 | 1.43 / 2.13 / 3.04 | 1.41 / 2.25 / 2.52 |
| 16 connections through Envoy, allowed: req/s, p99 | 1762, 17.8 | 1586, 25.8 |
| From container start to the first correct allow, median of 5 | 247 | 222 |
| RSS after start / after the rounds (MiB) | 18 / 24 | 5 / 7 |

CPU only, no network (`possessio-microbench`), per allowed decision: Go 0.18 ms; the ES256 check alone, 0.07 ms.

Reading:

1. **Go meets the profile A target**: 1.70 to 1.92 ms at p99 for the gate alone, over two rounds, on a path with two
   network round trips (Redis and the PostgreSQL INSERT). The headroom is small, and most of 1 ms is I/O, not CPU:
   moving the observation INSERT off the request path is the next lever.
2. **Memory and start-up** stay at tens of MiB and fractions of a second, which fits profile A with one gate per
   service.
3. **Rust** ties with Go on the allowed path, where I/O dominates, and wins on memory, CPU and refusal latency. The
   numbers show no latency the request path needs that Go does not deliver, so on their own they do not justify the
   cost of §8.

## 14. PKI, CRL and enrollment (2026-11-28)

Maintainer's decision: `possessio-pki`, `possessio-crl` and `possessio-enroll` are Go (`go/pki`, `go/enroll`).

1. Reference vectors in `go/{pki,enroll}/testdata/reference-vectors.json` pin inputs and outputs: the CRL
   `tbsCertList`, the `ca.json` fragment, the JWK, the CSR PEM, the canonical hash-chained audit and the `device_id`
   come out identical byte for byte. The ECDSA signature is random, so the CRL check is on the `tbsCertList`.
2. Standard library only, no cgo, besides the `pgx` the gate already uses for the registry. The step-ca response is
   read with `jsonstrict`; no security input goes through `encoding/json`.
3. The published CRL comes from `possessio-crl` and never has an Issuing Distribution Point (BK-A23): step-ca always
   adds one, critical, and BoringSSL refuses it. A test checks the absence, and the test against a real step-ca checks
   that its CRL has an IDP and ours does not.
4. Strict choices: the certificate subject is compared byte for byte, and the CSR is read as strict DER (a non-minimal
   length is refused).
5. Signing through `crypto.Signer` (maintainer's decision, 2026-11-29): the intermediate key and the provisioner key
   live in a KMS or network HSM behind a generic `crypto.Signer` (`go/keys`: file in the lab only, AWS KMS and Vault
   Transit); an HSM that speaks only PKCS#11 gets a KMS proxy in front. No cgo and no in-process PKCS#11.
6. On iOS App Attest only binds to the mTLS key after the certificate is installed. Enrollment has a
   `pending_attestation` state with a short deadline (default 5 min, at most 10, maintainer's decision of 2026-11-29):
   the certificate is issued, the device stays inactive at the gate, and only becomes `active` with a valid attestation
   against the `clientDataHash` the server recomputes (BK-B8, BK-B15) with the mTLS key's SPKI; without it, the sweep
   revokes the device and the certificate.
7. A `cRLNumber` that only grows (maintainer's decision C, 2026-11-29, ST-193): `BuildCRL` stays stateless;
   `pki.CRLPublisher` keeps the last number per intermediate in a `CRLNumberStore` (atomic file or the registry's
   PostgreSQL), reserves the next one before signing and refuses lower or equal; `InspectCRLAgainst` and
   `pki.CRLMonitor` flag a regression at the edge (BAT-PKI-19).
