# Contributing

**English** · [Português (Brasil)](CONTRIBUTING.pt-BR.md) · [Español](CONTRIBUTING.es.md) · [简体中文](CONTRIBUTING.zh-Hans.md)

Thank you for helping. Possessio is security-sensitive code shared by three languages, so the process is stricter than usual. The short version: spec first, test first, all three implementations together, nothing company-specific.

## Principles

1. **The specification comes first.** A behavior change starts in [`spec/README.md`](spec/README.md) and, where possible, with a new vector in `spec/vectors/`.
2. **Tests first (TDD).** Write the test, watch it fail, implement. History shows `test:` / `feat:` commit pairs.
3. **The implementations move together.** A format rule (`htu`, `ath`, `jkt`, CSR) changes in Swift, Kotlin, the server (`go/`) and the JVM integration in the same change, against the same vector.
4. **Nothing specific to a company or customer** in code, examples, tests or commits: no hosts, names, identifiers, URNs or topology. Use `example.com` and `urn:example:`.
5. **No runtime dependencies** in `core`, `server` and the Swift package, unless the decision is recorded in the CHANGELOG.
6. **Formal model in sync.** If a rule covered by `formal/` changes, update the model and the proofs; `bun formal/check.ts` must pass.
7. **Documentation in several languages.** English is the source and prevails. A change to a page in English updates its pt-BR version (`*.pt-BR.md`, `docs/pt-BR/`) in the same change. The Spanish (`*.es.md`, `docs/es/`) and Simplified Chinese (`*.zh-Hans.md`, `docs/zh-Hans/`) versions are updated in the same change when possible; otherwise, record the pending page in the CHANGELOG.

## License of contributions (DCO)

The server side is AGPL-3.0-only and the client SDKs (`swift/`, `Package.swift`, `kotlin/`, `web/`, `bindings/`) are Apache 2.0, copyright Under Protection Consultoria em Informática LTDA ("Under Protection"); see [LICENSING.md](LICENSING.md). Every contribution is accepted under the license of the file or folder it changes (inbound = outbound; for Apache 2.0, section 5) and requires the [Developer Certificate of Origin 1.1](https://developercertificate.org/): by signing off the commit you state that you have the right to submit that code under this license.

```bash
git commit -s   # adds "Signed-off-by: Name <email>"
```

Commits without `Signed-off-by` are not accepted. Third-party code is only accepted under a license compatible with both Apache 2.0 and AGPL-3.0 (Apache 2.0, MIT, BSD, ISC and similar), recorded in `NOTICE` when the license requires it. New files start with the header (use `Apache-2.0` instead of `AGPL-3.0-only` in the client SDK paths):

```
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
```

using the comment syntax of the language (`//` in Swift, Kotlin, Go and the JVM integration, `--` in Lean).

## Repository layout

| Path | Contents |
|---|---|
| `spec/` | Library specification, shared vectors and the server contract suite (source of truth) |
| `swift/` | `Possessio` Swift package sources and tests (manifest at the root, `Package.swift`) |
| `kotlin/core`, `kotlin/okhttp`, `kotlin/android` | Kotlin modules |
| `go/` | Server side: validator, gate and suite modules ([`go/README.md`](go/README.md)) |
| `java/` | JVM integration: validation library, `possessio-context`, Keycloak, and the CLI, updater and guard authoring tools |
| `formal/` | Lean 4 models and proofs |
| `tools/vectors/`, `tools/contract/` | Vector and contract generators (WebCrypto + OpenSSL, independent of the libraries) |
| `docs/` | Documentation (`docs/pt-BR/`, `docs/es/`, `docs/zh-Hans/` for translations); `docs/brand/` for the logo |

## Environment

- Xcode 26+ (Swift 6, language mode 6, strict concurrency)
- Go (version in `tools/ci/versions.env`) for the server side
- JDK 17 for the Android client and the JVM integration
- Android SDK (optional: without it the Android module is left out of the build)
- Bun (vectors, contract and the formal check)
- Lean 4 via `elan` (only to work on `formal/`)

```bash
swift test
./gradlew test
./gradlew :possessio-android:assembleRelease
./gradlew :possessio-android:connectedDebugAndroidTest   # emulator or device
bun formal/check.ts
```

## Vectors

`bun tools/vectors/generate.ts` regenerates `spec/vectors/vectors.json` keeping the keys; `--rotate` creates new keys. Vectors come from WebCrypto and OpenSSL, never from the libraries themselves. Never edit `vectors.json` by hand.

## Commits and versions

- [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `test:`, `docs:`, `chore:`), scopes `swift`, `jvm`, `server`, `android`, `spec`, `formal`.
- [Semantic Versioning](https://semver.org/). Record every visible change in `CHANGELOG.md` under *Unreleased*. Before 1.0, minor versions may break the API.
- Community behavior follows the [Contributor Covenant 2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/).

## Security issues

Do not open public issues or pull requests for vulnerabilities. Follow [SECURITY.md](SECURITY.md).

## Release

CI has one entry point, `tools/ci/ci.sh` ([docs/ci.md](docs/ci.md), [S-0020](spec/suite/adr/S-0020-ci-merge-gate.md)): the git hooks, the local merge queue and `.github/workflows/` run the same lanes. Run `tools/ci/ci.sh hooks install` once; finish every branch with `tools/ci/ci.sh merge-check <branch>`. `main` only takes merges from the queue. The forge workflows do nothing until the repository has a remote.

**Maven Central** (plugin `com.vanniktech.maven.publish`):

1. Verify the `GROUP` namespace (in `gradle.properties`) on the Central Portal. `dev.possessio` requires owning the `possessio.dev` domain (no DNS on 2026-11-27; check with the registrar). `io.github.possessio` cannot be used: the `Possessio` GitHub account belongs to someone else. Alternative: `io.github.<your-user>`.
2. Fill `POM_URL` and `POM_SCM_*` with the real repository address.
3. Credentials and the signing key stay **outside the repository**, in `~/.gradle/gradle.properties` or environment variables: `mavenCentralUsername`, `mavenCentralPassword`, `signingInMemoryKey`, `signingInMemoryKeyPassword` (or `ORG_GRADLE_PROJECT_*`).
4. `VERSION_NAME` without `-SNAPSHOT`, then `./gradlew publishToMavenCentral`.

**Swift Package Manager**: tag `vX.Y.Z` on the same commit as the Maven release.

## Checklist for a pull request

- [ ] Spec updated (and a vector, if the rule is testable).
- [ ] Tests written first, now green: `swift test`, `./gradlew test`.
- [ ] Android module builds, if you have the SDK.
- [ ] `bun formal/check.ts` green, if the change touches a modeled rule.
- [ ] CHANGELOG entry under *Unreleased*.
- [ ] Documentation updated in English and pt-BR (and in es and zh-Hans, or recorded as pending).
- [ ] No company or customer data anywhere in the diff or commit messages.
- [ ] License header on new files; commits signed off.
