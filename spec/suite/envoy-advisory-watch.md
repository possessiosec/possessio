# Envoy advisory watch

**English** · [Português (Brasil)](envoy-advisory-watch.pt-BR.md)

> Draft 0.1.0 · implemented in `go/advisory` and `go/cmd/possessio-advisory`; scheduled by `.github/workflows/advisory-components.yml` ([component-watch.md](component-watch.md)), run locally with `deploy/hardening/component-watch.sh`. Builds on [edge-vulnerability-response.md](edge-vulnerability-response.md) (deadlines `BK-EX50`, `BK-EX51`) and on the image lockfile of [hardening.md](hardening.md) (`BK-H21`, `BK-H24`).

## 1. Why

The edge runs the Envoy pinned in `deploy/hardening/images.lock`. The deadlines of BK-EX50 only help if someone notices the advisory. Until now a person had to read the Envoy security page, compare it with the pin by hand, and write the pin change. This watch does the reading and the comparison, and writes the change for review. It never applies it: the image still moves through the signed release and the canary of S-0012.

## 2. Sources

- The published GitHub security advisories of `envoyproxy/envoy` (REST API, every page, cursor pagination). Per advisory: id, CVE, severity, CVSS, publication, withdrawal, and each `vulnerable_version_range` with its `patched_versions`.
- The 100 most recent GitHub releases of `envoyproxy/envoy`: tag, publication, and the notes (a security marker: a line "security fixes" or a CVE id).
- With `-resolve`, the Docker Hub registry, for the digest of the new tags only (anonymous pull token, HEAD on the manifest).

The endpoints are constants. A pagination `Link` is reduced to its cursor and the next URL is rebuilt from the constant, so a response cannot point the watch at another host. No redirect is followed; each page is capped at 8 MiB and read with the strict JSON parser. A member the watch uses with the wrong type refuses the whole source. An empty source is an error, never "nothing pending".

## 3. Decision per advisory

For each pinned Envoy version (from the lockfile and from every file that copies it):

1. A fixed version in the same line (`MAJOR.MINOR`) decides alone: below it is affected, with that version as the minimum fix; at or above it is not affected. GitHub ranges often ignore backports (`<1.40.0` with `1.36.12` fixed), so the range only decides when the line has no fixed version.
2. A line newer than every fixed version is taken as fixed (it was cut after the fix).
3. Otherwise the range decides (terms joined by commas or spaces, all must hold). A pin inside the range with no fix in its line is affected with no fix in the line.
4. No fixed version and no readable range is undecided and goes to triage. `deploy/hardening/advisories-triaged.txt` lists advisories a person already judged (`<GHSA id> <reason>`); it silences only an undecided advisory, never one the data shows affecting the pin.

From the release notes:

- a newer release of the pinned line with a security marker is pending, severity unknown;
- a pinned line outside the 4 newest lines is out of support (triage);
- security releases in newer lines more than 72 h after the last release of the pinned line are a fix that may never reach it (triage).

The target is the smallest fixed version above the pin that clears every pending advisory and security release, taken from the versions they name.

## 4. Deadlines and exit

The clock starts at publication. Critical 72 h (the watch cannot tell whether a flaw is exploited or reachable from the edge, so it takes the strictest tier of BK-EX50 and leaves a downgrade to a person), high and unknown 7 d, medium 30 d, low none.

| Exit | Meaning | Job |
|---|---|---|
| 0 | nothing pending | green |
| 10 | pending within the deadline | issue with the report and the patch |
| 11 | a deadline has passed | issue, and the job fails (alarm) |
| 12 | triage | issue with the report |
| 1 | a source or file could not be read | job fails |

## 5. The patch

With `-patch FILE` the watch writes a unified diff that moves the Envoy lines of the lockfile (tag and digest) and every `envoyproxy/envoy:<tag>@<digest>` copy in the pin files of `envoy-pin.test.sh`, and nothing else. Without a resolved digest the lockfile gets `-` and the copies lose their `@digest`: the format gate of `pin-digests.sh --verify-format` and the digest tests refuse that until someone resolves it. The workflow has `contents: read` and `issues: write` only; it cannot push or open a pull request.

## 6. Requirements (`BK-EX61..EX66`)

| ID | Requirement |
|---|---|
| BK-EX61 | The watch reads only the fixed public endpoints (advisories, releases, and with `-resolve` the registry), follows only the pagination cursor, follows no redirect, caps each page, parses with the strict parser, and treats an unreadable or empty source as an error. |
| BK-EX62 | Per advisory and pinned version: a fixed version in the same line decides before the range; a line newer than every fix is fixed; otherwise the range; no data is undecided. Deadline from publication: critical 72 h, high and unknown 7 d, medium 30 d. |
| BK-EX63 | Exit 10 pending, 11 past a deadline, 12 triage, 0 nothing, 1 error; the scheduled job opens or updates one issue per kind and fails on 11. |
| BK-EX64 | Release notes count: a security release in the pinned line is pending; a line outside the 4 newest is out of support; security releases in newer lines more than 72 h after the line's last release are flagged. |
| BK-EX65 | The patch moves tag and digest together, only on Envoy lines of the lockfile and their copies; an unresolved digest is visible and fails the format gate; nothing is applied, committed or pushed by the watch. |
| BK-EX66 | The triage file silences only undecided advisories, each with a reason; a malformed line fails the run. |

## 7. Threat

| ID | Threat | Treatment | Rules | Level |
|---|---|---|---|---|
| ST-770 | An Envoy advisory affecting the pinned version goes unnoticed past the BK-EX50 deadline, or the watch is fooled into saying nothing (a changed API, an empty page, a redirect to another host, a triage entry that silences a real advisory) | Scheduled read every 6 h; strict parsing with refusal on a wrong type; empty source is an error; cursor-only pagination and no redirects; triage only for undecided advisories, with a reason, under review; overdue fails the job. Residual: a flaw fixed with no advisory and no security marker in the notes is not seen; the deadline starts at publication, not at the private notice to the maintainer; severity comes from GitHub, not from the suite's exposure | BK-EX61..EX66 | Medium |

## 8. Tests

`go test ./advisory ./cmd/possessio-advisory`, with fixtures taken from the public Envoy data and no network:

1. The pin of today (1.36.13): no advisory affects it; the line is out of support and newer lines had security releases after its last one; exit 12 (BK-EX61, BK-EX64).
2. Replayed on 2026-10-12, 1.36.11 has a high and a medium advisory within their deadlines and a security release of its own line; target 1.36.12; exit 10 (BK-EX62, BK-EX63).
3. Replayed on 2026-10-24, the high one is past its deadline; exit 11; the critical one gets 72 h from publication (BK-EX63).
4. The judge table: backport before range, newer line, open range, space-separated range, commit range undecided (BK-EX62).
5. Strict parsing refuses wrong types, malformed ids and dates, duplicate members (BK-EX61); pagination ignores a foreign host in `Link`; a redirect, a non-200 and a malformed cursor are errors.
6. The patch: exact diff for a resolved digest; `-` and no `@digest` when unresolved; a malformed digest refused; the repository left unchanged (BK-EX65). The diff applies with `git apply` on a copy of the real pin files.
7. The triage file silences an undecided advisory and not an affecting one; a line without a reason fails (BK-EX66).
