# CI and the merge queue

**English** · [Português (Brasil)](pt-BR/ci.md)

Every change reaches `main` the same way: a branch, the lanes it touches, a security gate, a report, a `--no-ff` merge. The rules are in [S-0020](../spec/suite/adr/S-0020-ci-merge-gate.md); this page is the how-to.

```
branch ──commit──► pre-commit (secrets, private terms, headers, Go rules)   seconds
   │               commit-msg (Conventional Commits, author, Signed-off-by)
   │
   ├─ ci.sh run ──► affected lanes on your working tree                      minutes
   │
   └─ ci.sh merge-check ─► branch merged into current main in a scratch worktree
                           main's CI judges it (and the branch's CI too, if it changes CI)
                           strict: an affected lane that cannot run fails
                           report keyed by the merged tree
        ci.sh merge ─────► --no-ff merge only with a passing report for this main × branch × tree
                           CI-Report / CI-Lanes / CI-Tree trailers, report in git notes --ref=ci
main ◄── reference-transaction hook refuses anything else (direct commit, fast-forward, reset)
```

## First time on a machine

Toolchains: Go (the CI pins `GO_TOOLCHAIN` in `tools/ci/versions.env` and downloads it), Bun, JDK 17 and 21 (the Gradle toolchains), Rust, Xcode, Android SDK, Flutter and Lean. On the maintainer's Mac, load `~/.config/devmobile/env.zsh` first so Flutter and the Android SDK are on the path.

```bash
tools/ci/ci.sh doctor          # what is installed, which lanes can run here
tools/ci/ci.sh tools           # pinned scanners (gitleaks, gosec, govulncheck, osv-scanner, syft, cosign...) into ~/.cache/possessio-ci/bin
tools/ci/ci.sh hooks install   # .githooks + protection of main
```

Optional, never committed: a list of private terms (customer and supplier names, hosts), one regular expression per line, in `.git/info/possessio-private-terms`. The `policy` lane and the `pre-commit` hook refuse any of them anywhere in the tree.

## Day to day

```bash
git switch -c feat/something
# ... test first, then code ...
tools/ci/ci.sh run                 # only the lanes your change touches
tools/ci/ci.sh merge-check feat/something   # green: merges into main by itself (MERGE_MODE=auto)
```

Several finished branches, in order, each tested on top of the previous one:

```bash
tools/ci/ci.sh queue feat/a fix/b docs/c           # MERGE_MODE=auto: each one merges as soon as it is green
tools/ci/ci.sh status                              # latest reports
```

If `main` moved after your check, `merge` refuses the old report: run `merge-check` again.

To verify without touching `main`, use `merge-check BRANCH --check-only` (or `MERGE_MODE=check`, which also works for `queue`). A check against another base, `merge-check BRANCH --into integ/x`, never merges. `MERGE_MODE` given on the command line wins over `policy.env`.

## Resources

Lanes run one at a time. Gradle runs without a daemon and the Kotlin compiler inside it; after every lane the CI stops any Gradle or Kotlin daemon and test server left behind. Nothing stays idle on the machine between runs.

## Lanes

| Lane | Runs when | Main tools |
|---|---|---|
| policy, secrets, sast, deps | always | `policy.ts`, gitleaks, gosec (+ semgrep, CodeQL on the forge), osv-scanner |
| go | `go/`, contract cases, vectors | gofmt, vet, `test -race`, staticcheck, errcheck, govulncheck |
| jvm, android | `java/`, `kotlin/`, Gradle | `./gradlew test`, Android build and lint |
| contract | validators and cases | neutral runner against the gate and the JVM integration |
| vectors, formal | `spec/`, `tools/vectors/`, `formal/` | vector reproducibility, Lean proofs |
| web, rn, flutter, swift | each SDK | `bun test`, `flutter test`, `swift test` + iOS build |

A change under `tools/ci/`, `.githooks/` or `.github/` runs every lane. The map is `tools/ci/lanes.txt`.

## Security findings

`FINDINGS_MODE=block` (in `tools/ci/policy.env`, the maintainer's choice): every finding at MEDIUM or above blocks, old or new. Only entries of `tools/ci/baseline.json` marked `kind: false-positive` pass; the other entries are the work list of findings to fix. With `FINDINGS_MODE=baseline`, entries pass until their expiry.

To accept a finding: fix it if you can. If not, on a branch of its own, run the lane, then

```bash
tools/ci/ci.sh baseline update --reason "why this is acceptable until the expiry"
```

review the diff of `baseline.json`, and send that branch through the queue first. Accepting risk is never a side effect of another change.

## When a lane cannot run

`merge-check` is strict. Without a toolchain the affected lane fails. To merge anyway, declare it, and the declaration goes into the report:

```bash
CI_ALLOW_SKIP="swift:no macOS on this runner" tools/ci/ci.sh merge-check feat/x
```

Vulnerability databases (osv.dev, vuln.go.dev) unreachable is a failure, not a skip.

Absence is never success. A lane whose subject is missing (a directory or a checker script it promises) fails
instead of passing with a note, and the forge refuses a lane summary whose notes say nothing was verified. Go
tests that skip themselves inside a green lane are read from `go test -json`; each skip must be listed with its
reason in `tools/ci/go-skips.txt`, and a new one fails the `go` lane (adding a line is an acceptance, like
`baseline.json`).
The same file must accept, by name, a package that passes without any test passing (a `TestMain` that exits early),
a skipped subtest (`pkg TestX/*` accepts all subtests of `TestX`) and a test file left out of the build by a custom
build tag; a file only for another operating system does not count. `bun test` (web, React Native), JUnit (jvm)
and `flutter test` fail on any skipped or to-do test and on zero tests. Each fuzz target must show the fuzzer
running, and an empty target list fails. In strict mode the hardening lane must be able to run the CLI, to check the Envoy
configuration it generates. Both the forge (`verify-forge.sh`) and the local queue (`report.ts`) refuse a green test lane that does
not state how many tests passed.
The `go` lane is triggered by any change outside a short list of paths Go code never reads (`go-except` in
`tools/ci/lanes.txt`, checked by `tools/ci/test/go-reads.test.sh`), so a forgotten path makes it run, not skip.
Every `*_test.go` file must build on Linux or macOS, every fuzz target needs a seed that passes, `bun test` runs
with `CI=true` (no `test.only`), `swift test` must report tests run and none skipped, each Gradle module with
tests must produce its own report, and a merge-check run that exits with an error marks its report as failed.
Changed files are listed without rename detection, so moving a file out of a lane's area still triggers that lane.
The fuzz lane runs on any change under `go/`, and the hardening lane on changes to the CLI that generates the Envoy
configuration. A scanner that crashes or writes no report fails its lane (`findings.ts` refuses a missing report,
and the lanes check each scanner's exit code); only staticcheck and errcheck may write an empty report when clean.
The jvm lane removes old Gradle test reports first, so a rerun without changes still runs the tests
Changed paths are read with `core.quotePath=false`, so a file name with accents triggers its lane. A report in which
the scanner says it analysed nothing (staticcheck `compile`, gosec `Golang errors`, semgrep `errors`) blocks. The jvm
lane runs without Gradle's build cache (a `FROM-CACHE` test task runs no test). The swift lane counts XCTest and Swift
Testing, and a skip in either fails. The threat traceability table is checked in the policy lane, on every change.
Changed paths are read raw (`git diff -z`); a name with a space, quote, backslash or control character runs every
lane. The SDK lanes also run when the shared vectors and bridge cases in `spec/` change, and the android lane when the
Kotlin core or the root Gradle files change. osv-scanner finding no package at all (exit 128) fails the deps lane.
(`tools/ci/test/ausencias.test.sh` covers all of this.)

## Emergencies

`POSSESSIO_CI_BYPASS="reason" git ...` lets one ref update through the protection of `main` and writes it to `.git/possessio-ci/bypass.log`. Use it for recovery, never for convenience.

## Release

`tools/ci/ci.sh release-local` builds reproducible Go binaries, CycloneDX and SPDX SBOMs, an in-toto provenance statement and a cosign signature for each file, with a local lab key. On the forge, `release.yml` does the same with keyless signatures and SLSA provenance: the signed channel that `possessio-updater` verifies (S-0012).

Before a release, `tools/release/codeql.sh` runs CodeQL `go-security-extended` by hand on `go/` and `go/sensor`, with the validation models in `tools/release/codeql-models/`. It stays out of `ci.sh`: CodeQL is free for manual analysis of OSI-licensed code like this one, and in CI only with the repository on GitHub.com or with paid GitHub Advanced Security.

## On the forge

`.github/workflows/ci.yml` calls the same `ci.sh lanes` and `ci.sh lane`. Make `ci-gate` the only required check of `main` and turn on the merge queue. Before that, run `tools/ci/ci.sh pin-actions` to pin every Action by SHA, then set `ACTIONS_PIN_MODE=block`. Store the private term list as the `POSSESSIO_PRIVATE_TERMS` secret.
