# Legacy application lab

**English** · [Português (Brasil)](README.pt-BR.md)

Two applications that know nothing about proof of possession, a real identity provider, the enrollment service and the gate, on one machine. The applications run from their projects' own images with no code change. The lab answers one question with a run anyone can repeat: can the transition from bearer tokens to bound tokens be made in front of applications like these, and what does an attacker who stole a token or a session cookie get?

```sh
deploy/lab/legacy/run.sh
```

The script builds the three binaries, creates a throwaway PKI and gate configuration under `state/`, starts everything, runs the client, writes `results/<UTC time>.json` and tears the lab down. It exits non-zero if any check fails. `KEEP=1` leaves it running; otherwise the throwaway keys under `state/` are deleted on exit.

Needs on the host: Go 1.27.5 or later, Docker with the Compose plugin, `curl`, `git`, and ports 8443, 8444, 9443, 9444 and 8180 free on `127.0.0.1`.

## What runs

| Piece | Image or binary | Role |
|---|---|---|
| Keycloak | `quay.io/keycloak/keycloak` | Identity provider. Issues DPoP-bound access tokens (`cnf.jkt`) when the client sends a proof, plain bearer tokens when it does not |
| `possessio-enroll` | `go/cmd/possessio-enroll` | Enrolls devices: challenge, CSR, certificate from a lab CA, registry in PostgreSQL |
| Envoy + `possessio-gate` | `go/cmd/possessio-gate` | The edge. TLS with the device certificate optional in the handshake; every request goes to the gate |
| DVWA + MariaDB | `ghcr.io/digininja/dvwa` | Legacy application 1: PHP, its own login form, session cookie and anti-CSRF tokens. Route `/dvwa/**` in `enforce`, requiring proof, enrolled device and certificate |
| Gitea | `gitea/gitea` | Legacy application 2: trusts a user header written by the reverse proxy, as many internal applications do. Route `/gitea/**` in `monitor` with owner and expiry: the migration case |
| `possessio-legacylab` | `go/cmd/possessio-legacylab` | The client: the legitimate app, then the attacker |

The applications sit on an internal Docker network with no published port of their own. Two listeners of the lab reach them: the edge (`:8443`, every request goes to the gate) and the matrix baseline (`:8444`, the same Envoy with no gate, there so the matrix has a "before" column). The baseline listener and the operator's sidecar (`:9444`) exist only for the lab and are bound to `127.0.0.1`. They never receive the access token or the proof; Envoy removes both after the gate decides.

## What the client checks

Enrollment: a bearer token without a proof gets nothing; a token with a proof and a CSR gets a certificate; a second device for the same user is refused without step-up.

DVWA, as the legitimate app: installation page, a form POST carrying the application's own anti-CSRF token, the application's own login, an authenticated page.

DVWA, as an attacker holding the application's session cookie. Each attack has everything the legitimate app has except one factor, and the check requires the reason the gate itself wrote to its decision log. A refusal for any other reason fails the check.

| Check | What is missing | Reason required |
|---|---|---|
| A1 | everything but the cookie | `proof.MISSING` |
| A2 | the proof (token sent as `Bearer`, certificate present) | `proof.MISSING` |
| A3 | the right key (proof signed by another key, certificate present) | `binding.JKT_MISMATCH` |
| A4 | freshness (a captured proof sent again, certificate present) | `proof.JTI` |
| A5 | the device certificate | `cert.MISSING` |
| A6 | the right certificate (another enrolled device's) | `device.CERTIFICATE_MISMATCH` |

Gitea: the application sees the user the gate verified; a write through its API works; an identity header forged by the client never reaches it. A user with no device still gets in with a bearer token, because the route is in `monitor`; a user who has a device does not (`proof.MISSING`). The client then enrolls the second user and measures how long that user's bearer token keeps working.

Revocation: the operator revokes a device and the client measures how long the edge keeps accepting it (`device.REVOKED` afterwards).

The two measured windows have a bound: the gate's registry cache lifetime (30 s, `-registry-ttl`) plus 5 s. Above it the check fails.

The gate's reason is found by order: the client is the only client of the edge and sends one request at a time, so the decision line that appears after a request is that request's.

## Migration matrix

The same two applications are also routed under `/off/`, `/monitor/` and `/enforce/`, each prefix with the route in that mode, and on a second listener (`:8444`) with no gate at all, which is the baseline. The lab edge carries the same body cap as the production template (`deploy/envoy/envoy.yaml`): a request whose `content-length` is above 64 KiB is answered 413 by Envoy before the gate.

Fifteen functions of the two applications (pages, login, forms, a static asset, API calls, a download, and 100 KiB bodies sent both with a `content-length` and without one) are exercised by five clients. Three are migration clients, in all four arms: `legacy` (bearer token, user without a device), `conforming` (token bound to the device key, proof, device certificate) and `enrolled-bearer` (bearer token of a user who has a device). Two are attackers, behind the edge only: `no-token` (no credential at all) and `unenrolled-bound` (a bound token and a proof from a key that belongs to no device, no certificate). That is 270 cells. Each cell records the status, who answered (the edge's body cap, the gate, or the application) and the gate's decision and reason; `possessio-legacylab table -in results/<time>.json` prints them.

What the recorded runs show, as checks X1 to X11 and K1 to K4:

- Without the edge every function works for every migration client.
- A body with a `content-length` above 64 KiB is refused by the edge for every client in every mode, the conforming one included. An application that takes uploads larger than that does not work behind this edge as configured; the operator has to raise the cap for that route and accept that the gate will not inspect the body.
- The conforming client works in every other function in `off`, `monitor` and `enforce`, including a 100 KiB body sent without a `content-length`.
- The legacy client works in `off` and `monitor`, except when a body larger than 64 KiB reaches the gate in part: that request is refused with 413 (`request.BODY_NOT_INSPECTED`), and the download that depends on it finds no file (404). It is refused in every function in `enforce`.
- The bearer token of a user who has a device is refused in every function in all three modes.
- A request with no credential is refused in every function in `enforce`. In `off` and `monitor` it reaches the application, which is what those modes mean: DVWA serves it with its own login, and Gitea, which takes the user from the edge, answers 401 because no identity reaches it.
- A bound token from a key that belongs to no device is refused on the route that requires a device, in every mode, and works on the route that only requires a bound token.
- K1 and K2: the application's own session cookie without any token is refused in `enforce` and is served in `monitor`. A relaxed mode does not protect the application's own session.
- K3: a valid bearer token in the header with a second token in a form field is refused (`token.QUERY`).
- K4: the same 100 KiB body without a `content-length`, sent 40 times in `off` and `monitor` with a bearer token, is refused every time.

Two defects were found by this matrix and are fixed. The first run found the conforming client refused with 413 on large bodies in `off` and `monitor`, although the same request passes in `enforce` (`TestRelaxedUninspectedBodyOnlyBlocksRequestsRelaxedByMode`). K4 found that Envoy sometimes hands the gate a body cut at 64 KiB without the header that says it is partial: 9 of 40 and 4 of 40 such requests passed as inspected in two runs before the fix, and a diagnostic run saw 4 of 40 arrive with exactly 65,536 bytes and no partial flag. The adapter no longer counts a body of 64 KiB or more as seen, whatever the edge says (`TestBodyAtTheInspectionLimitIsNotWhole`); after the fix, 0 of 40 in two runs.

An earlier version of the matrix counted an application's 401 as a gate refusal whenever the gate had logged a reason for the request. A cell is now a gate refusal only when the gate's logged decision is `deny`.

## Limits

- No physical device: enrollment runs without attestation (`POSSESSIO_ENROLL_ALLOW_UNATTESTED`) and the first device needs no step-up. Both are refused by `possessio-enroll` outside lab mode. A successful step-up is not exercised here.
- The edge does not see the application's own session. Check L1 records it: a conforming user (enrolled device, own token, own certificate) who presents another user's DVWA session cookie is served by DVWA as that other user. Possession binds the token and the device; it does not bind a cookie the application issued by itself.
- The matrix covers two applications and fifteen functions chosen by hand. It is not a sample of legacy applications, and a function that is not in it has not been tried.
- The body cap is the production template's, but the rest of the lab edge is not: see the next item. WebSocket, gRPC and streaming requests are not exercised.
- The Envoy configuration is written for the lab and is smaller than `deploy/envoy/envoy.yaml`: no WAF, no rate limits, HTTP/1.1 only towards the client, no mTLS to the gate or to the backends.
- The gate only hands plain identity headers to a backend when the operator declares that the hop to it is mutually authenticated. In the lab that hop is a private Docker network without mTLS; the declaration in the generated `possessio-gate.json` is there so the lab runs, and is not true of the lab.
- The two measured windows are the gate's registry cache lifetime seen from outside, with one gate. They are not a distribution and say nothing about several gates.
- The client is a Go program, not a phone, and the browser path is not exercised here.
- Fixed passwords and a local CA. Ports are bound to `127.0.0.1`. Never a production layout.

## Recorded runs

Each result file carries the commit it ran on, whether the tree was clean, the Go, Docker and Compose versions and the image references. The gate's decision log of the run is next to it (`<time>.gate.jsonl`).

`results/` keeps six runs from 2026-12-09, clean tree, on the branch commit recorded in each file (Apple silicon, Colima VM with 4 CPUs and 6 GiB, Keycloak 26.4.7, Gitea 1.24.7, images pinned by digest in `compose.yaml`). The two latest (`20261209T085809Z`, `20261209T090821Z`) are the current matrix: all 43 checks passed in both. A revoked device kept being accepted for 29.98 s and 30.15 s. The bearer token of a user who had just enrolled a device kept working for 27.66 s and 28.36 s; the bound is the 30 s the gate keeps a registry answer plus the polling step, and how close a run gets to it depends on how old the cached answer is when the device is enrolled. The client sends one request with that token right before enrolling, but the cache does not refresh on a hit, and in these two runs the entry had been created about 2 s earlier by K4; the run described below, where it was newer, recorded 30.16 s. Neither figure is a measured worst case; the bound is. The two earlier runs (`20261209T063521Z`, `20261209T063651Z`) are the first matrix, 33 checks, without the body cap and the attacker rows; their 20.04 s and 21.51 s for the same window were not the worst case, because the cached answer was already old when the device was enrolled.

Two runs in between are kept because they are evidence, not because they passed. `20261209T083752Z` (39 of 41 checks) is the first run of the 270-cell matrix; its two failures were defects of the lab client, fixed in the next commit (an application's 401 counted as a gate refusal, and a wrong expected reason in K3). `20261209T084224Z` (41 of 42, commit `3a838f32`, before the adapter fix) is the only kept observation of the cut-body defect: check X4 failed because a 100 KiB JSON body without `content-length`, sent in `off` with a bearer token, was forwarded and the application answered 201. The rates quoted above (9 of 40, 4 of 40) and the diagnostic run that saw bodies of exactly 65,536 bytes without the partial flag were not kept as files; they are the authors' record of runs made while finding the defect, and a reader can check only the X4 failure in this file and the 0 of 40 in the two later ones. Why Envoy omits the flag is not established.

With Colima, run from a path the VM mounts (the home directory by default); a repository on an external volume is not visible to the containers. When running from a copy without `.git`, set `POSSESSIO_LAB_COMMIT` and `POSSESSIO_LAB_DIRTY` so the result records where the copy came from.
