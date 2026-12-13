# S-0020 · One CI entry point, a local merge queue and a security gate per branch

**English** · [Português (Brasil)](S-0020-ci-merge-gate.pt-BR.md)

- Status: **accepted** by the maintainer on 2026-11-29 with variants A, B and B of §6 · relates to S-0011, S-0012, S-0015 §7
- Context: work lands in many parallel branches and was merged in one big batch on 2026-11-28. The forge CI ran Swift, JVM, Lean and the contract against JVM only; it did not run `go test`, `-race`, `govulncheck`, cargo, web, React Native or Flutter, had no SBOM, signature or provenance, and pinned Actions by tag (review of 2026-11-28, R7). S-0015 §9.4 requires the Go controls of §7 in CI before the first Go module is merged, and the main branch already has about 18 000 lines of Go. The repository has no remote yet, so a forge CI alone protects nothing today.

## Decision

1. **One entry point.** `tools/ci/ci.sh` is the only definition of what is checked. Git hooks, the local merge queue and the forge workflow call the same lanes with the same pinned tools (`tools/ci/versions.env`). A lane that passes on the maintainer's machine is the same lane the forge runs.
2. **Lanes by path.** `tools/ci/lanes.txt` maps paths to lanes; a change runs only what it touches, plus `policy`, `secrets`, `sast` and `deps`, always. A change to the CI itself runs every lane.

   | Lane | Checks |
   |---|---|
   | policy | no customer data (generic patterns plus a private term list kept outside the repository), SPDX header, Conventional Commits, author, DCO, Actions pinned by SHA and without injection, Go rules of S-0015 §7 (no `encoding/json` on security input, no `math/rand`, no `InsecureSkipVerify` without pin, no suppression without reason, closed dependency list), TDD, three implementations and translation warnings |
   | secrets | gitleaks on the commits of the branch and on the whole tree; full history nightly |
   | sast | gosec on every Go module; semgrep with the project's rules when installed; CodeQL on the forge |
   | deps | osv-scanner over every lockfile (Go, Cargo, Gradle, Bun, pub), fail-closed when the advisory database is unreachable |
   | go | `gofmt`, `go mod verify`, `go vet`, `go test -race -shuffle`, staticcheck, errcheck, govulncheck, for `go`, `go/passkey` and `go/sensor` |
   | jvm, android | `./gradlew test`; Android build and lint when the SDK is present |
   | rust | `cargo test --locked`; clippy only warns, because Rust is only the S-0015 spike |
   | contract | the neutral runner against gate, JVM and Rust adapters; at least two must run |
   | vectors, formal | reproducible vectors; `bun formal/check.ts` (no `sorry`, standard axioms only) |
   | web, rn, flutter, swift | `bun test`; `flutter analyze` and `flutter test`; `swift test` and the iOS build on macOS |

3. **Security findings against a dated baseline (variant A of §6.2).** Every scanner's output is normalized by `tools/ci/findings.ts` and fingerprinted by tool, rule, file and the text of the flagged line, not its number. A finding at or above `FINDINGS_MIN_SEVERITY` (MEDIUM) that is not in `tools/ci/baseline.json` blocks. A baseline entry carries a reason, an owner and an expiry (30 days); once expired it blocks again. Entries that no longer match are reported for removal. Accepting a new finding is its own change through the queue, because the queue judges with the main branch's baseline.
4. **Local merge queue (variant A of §6.1 and §6.3).** `ci.sh merge-check <branch>` merges the branch into the current main in a separate worktree, runs every affected lane in strict mode (an affected lane that cannot run fails unless the skip is declared, and the declaration goes into the report) and writes a report keyed by the merged tree. The rules that judge are main's: if the branch changes the CI, the branch's version must pass as well. `ci.sh merge <branch>` accepts only a passing report for the same main, branch and tree, merges with `--no-ff`, adds `CI-Report`, `CI-Lanes` and `CI-Tree` trailers and stores the report in `git notes --ref=ci`. `ci.sh queue a b c` processes branches in order, each against the main that already contains the previous one.
5. **Main is protected locally.** `ci.sh hooks install` sets `core.hooksPath=.githooks`. The `reference-transaction` hook refuses any update of `main` that is not a merge commit whose tree has a passing report against the previous `main`: direct commits, fast-forwards and resets are refused. An emergency bypass (`POSSESSIO_CI_BYPASS="reason"`) is written to `.git/possessio-ci/bypass.log`. Hooks run a snapshot of main's CI, so a checked-out branch cannot relax the rules that judge it. `pre-commit` checks staged secrets, private terms, headers and Go rules in seconds; `commit-msg` checks the message and adds `Signed-off-by` when missing.
6. **Release with provenance.** `release.yml` runs the full CI, builds reproducible artifacts (`-trimpath`, no build ID), produces CycloneDX and SPDX SBOMs, signs each artifact with cosign keyless under the workflow identity and attaches SLSA build provenance. This is the signed channel that `possessio-updater` verifies before a green stack (S-0012, BK-U10). `ci.sh release-local` does the same in the lab with a local key and an in-toto statement (SLSA Build L1), for testing the updater without a forge.
7. **Forge ready, off until a remote exists.** `ci.yml` plans lanes with the same `ci.sh lanes`, runs them in a matrix (Swift on macOS), adds CodeQL and exposes one required check, `ci-gate`, suitable for branch protection and a merge queue.

## 6. Variants for the maintainer

1. Where CI runs without a remote: **A, chosen by the maintainer on 2026-11-29**: script + hooks + local queue, run on the maintainer's Mac; B Dagger in containers; C `act` running the workflows.
2. Existing findings: **B, chosen by the maintainer on 2026-11-29**: block everything now (`FINDINGS_MODE=block`); only baseline entries marked `kind: false-positive` (scanner errors, such as test fixtures flagged by gitleaks) pass; the other entries are the list of what must be fixed before anything merges. A (dated baseline) and C (report only) remain switchable in `policy.env`.
3. Who merges after green: **B, chosen by the maintainer on 2026-11-29**: automatic when green (`MERGE_MODE=auto`): `merge-check` merges into `main` itself as soon as every gate passes, from any checkout, and the hook still checks the report. A (`confirm`, the maintainer runs `ci.sh merge`) and C (integration branch) remain possible.

## Consequences

- Nothing reaches `main` without a branch and a report; changelog and roadmap edits travel inside the branch they describe.
- Threads that work in parallel stop merging by hand: each finishes with `ci.sh merge-check`, and the maintainer merges with `ci.sh merge` or `ci.sh queue`.
- The first baseline records the debt that was on `main` at `9c3cb37` with a 30-day expiry; it is a work list, not an acceptance of risk.
- Remaining gaps: differential fuzzing gate × JVM (S-0015 §7) is not a lane yet; CodeQL on a private repository needs GitHub Code Security; Swift, the iOS build and Lean only run where their toolchains exist (the maintainer's Mac and the forge).

## Not verified

- The forge workflow has never run: there is no remote. `actionlint` passes.
- Lanes `swift`, `android`, `flutter`, `formal`, `jvm` and `deps` (and govulncheck) were not run in the author's environment; they need the maintainer's Mac, which has the toolchains and the network.
