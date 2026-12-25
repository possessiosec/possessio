# Component watch and proven swaps

**English** · [Português (Brasil)](component-watch.pt-BR.md)

> Draft 0.1.0 · implemented in `go/advisory`, `go/cmd/possessio-advisory` and `deploy/hardening/component-swap.sh`; scheduled by `.github/workflows/advisory-components.yml`, run locally with `deploy/hardening/component-watch.sh`. Extends [envoy-advisory-watch.md](envoy-advisory-watch.md) (sources, decision and deadlines, `BK-EX61..EX66`) to everything the suite pins. Where the two languages differ, the English version prevails.

## 1. Why

A customer's automatic update brings the images of the suite's release and nothing else. A third-party component only moves when a release of the suite pins a newer one. So the watch belongs here: it notices that a pinned component has an advisory or a new version, writes the swap, and proves the swap with the real images before anyone is asked to review it.

## 2. What is watched

Every line of `deploy/hardening/images.lock` belongs to exactly one component of the table in `go/advisory/components.go`; a line that belongs to none fails the run. Tetragon (`deploy/container/base-install.sh`) and cosign (`tools/ci/versions.env`) are pinned outside the lockfile and are in the table too.

| Component | Security signal | Routine signal |
|---|---|---|
| Envoy, Tetragon, Keycloak, Vault, SPIRE, spiffe-helper, step-ca | advisories of the project's repository, GitHub's advisory database for its packages, and release notes | newest release of the pinned line, or the same tag rebuilt |
| cosign | the same | reported only, never swapped (§4) |
| Redis, PostgreSQL, base images | none of their own: the image is rebuilt under the same tag | the digest the tag points to now |

Go's standard library and modules are covered by `govulncheck` and OSV-Scanner in CI, not here.

## 3. Rounds

Every 6 h the watch reads only advisories. Once a week it also reads routine. Routine never crosses the release line (`MAJOR.MINOR`). A security fix inside the pinned line is proposed first, even when another advisory is only fixed in a newer line; the report then says what stays open. When the fix inside the line has no public image, the version that clears everything is proposed and the change of line is said.

Exit codes are those of BK-EX63, plus 13: only routine to propose. A source that cannot be read marks its component `NÃO CONFERIDO` and the round goes on; the exit is 1 unless another component has an advisory pending or overdue, which comes first.

## 4. The swap

The plan holds, per component, the old and new tag and digest. `apply` turns it into a diff without reading the network: the lock line, every `image:tag@digest` copy and, for Tetragon, the version and both SHA-256 (from the digest GitHub computes for each release package). A copy of the old digest in any other form is an error, because half a swap runs two versions. `CHANGELOG.md`, recorded results and test data stay as they are.

cosign is reported and never swapped. An installed `update.sh` demands the exact cosign version it was released with; a new pin without the new binary on the server would stop that customer's automatic update.

## 5. The proof

Each swap is applied alone and proven alone, by `component-swap.sh` with the real images:

- every image: the new one exists for amd64 and arm64 if the old one did, opens without root, network, writes or capabilities, and says the version of its tag;
- Envoy and Redis: the mutual TLS proof with the real gate (`test/mtls.test.sh`), Envoy validating the production configuration included;
- PostgreSQL: the same proof, plus the installed customer's case: the new image opens and reads the data written by the old one, the text collation version did not change, and the old image opens the data again after the new one wrote. A new major version fails here: it needs a migration, not a swap;
- Tetragon: the packages match the new SHA-256 and contain only the paths `base-install.sh` accepts. Loading the policies on a real kernel is not part of this proof.

Then the hardening, installer and Go tests run on the swapped tree. Only the components that passed enter the patch; the ones that failed are named in the issue.

The job that opens the new images has no write permission and no secret. The job that writes the issue opens no image and takes from the other only the names of the components that passed; it derives the patch again from the plan, with every field checked. Nobody but a reviewer commits, and the new pin reaches customers through a signed release of the suite, with its canary and rollback (S-0012).

## 6. Requirements (`BK-EX67..EX72`)

| ID | Requirement |
|---|---|
| BK-EX67 | Every lockfile line belongs to exactly one watched component; one that does not fails the run. |
| BK-EX68 | Advisories come from the project's repository and from the advisory database, only for the project's own packages; a source that fails is reported per component and never hides another component's alarm. |
| BK-EX69 | Routine (new version of the line, rebuilt image) is read once a week, never crosses the line, and has its own exit code. |
| BK-EX70 | Tetragon moves with both SHA-256 or not at all; cosign is only reported. |
| BK-EX71 | A swap moves the lock line and every copy together, leaves history alone, and refuses a copy it cannot rewrite. |
| BK-EX72 | A swap is only proposed after `component-swap.sh` passes with the real images; PostgreSQL has to open the old data and go back. |

## 7. Threats

| ID | Threat | Treatment | Rules | Level |
|---|---|---|---|---|
| ST-1220 | A flaw in a pinned component other than Envoy goes unnoticed: a component nobody watches, a project that publishes outside its repository, or a source that is down while the round says "nothing pending" | The table must cover the lockfile; two advisory sources plus release notes; an unread source is said and exits 1. Residual: Redis, PostgreSQL and the base images have no advisory of their own here, so a fix in them waits up to a week for the routine round; a flaw without an advisory is not seen | BK-EX67..EX69 | Medium |
| ST-1221 | The watch itself becomes the way in: a poisoned image runs in the job that writes, a tampered plan writes something else into the repository, or a swap breaks installed customers' data | The job that opens images cannot write and has no secret; the plan is parsed with closed forms and the patch is derived again from it; no commit and no push; PostgreSQL proven on old data with the way back; the GitHub token never goes to a registry. Residual: a poisoned image published by the project itself, with the right tag, passes; the reviewer sees the digest and the source | BK-EX70..EX72 | Medium |

## 8. Tests

`go test ./advisory ./cmd/possessio-advisory` (no network) covers BK-EX67..EX71 and the plan parser; the real tree is used to check that no old digest is left behind. `component-swap.sh` needs Docker and runs in the scheduled job; it was exercised with public images: PostgreSQL 17.5 to 17.6 passes, 16.9 to 17.5 is refused with the reason, and Vault, step-ca and the echo image pass.

The workflow `advisory-components.yml` passes actionlint but has not run on GitHub Actions yet: its first scheduled or manual run is its test (the API limits, the matrix with real images, the issue it writes). The job that runs the new images restores and saves no Go cache, so an image cannot leave a poisoned module cache for the CI of the main branch.
