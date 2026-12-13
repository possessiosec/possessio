# Agent enrollment

**English** · [Português (Brasil)](agent-enrollment.pt-BR.md)

Decision: [S-0042](adr/S-0042-agent-enrollment.md). Code: `go/sensor/internal/enroll`, `possessio-sensor enroll`, `possessio-collector -enroll-dir`, `go/console/agents.go`, `go/sensor/install.sh`, `deploy/container/enroll.sh`, `deploy/hardening/compose/compose.enroll.yaml`. Rules `BK-AE01..AE11`, threats ST-383 to ST-389 and ST-1080 to ST-1083.

Packages for legacy servers come from the console once the protection host and the console are up, already tied to that console. A server generates its own keys and enrolls with a single-use code; it counts only after an admin approves it. This replaces registering the sensor's public key by hand.

## 1. Shared directory

The console and the collector share one directory (same account, 0700, records 0600, atomic writes):

| Path | Written by | Content |
| --- | --- | --- |
| `codes/<sha256(code)>.json` | console | `{"expires":unix,"fence":bool,"by":operator}`; the code itself is never stored |
| `pending/<id>.json` | collector | the request: id, base64 Ed25519 key, fingerprint (first 16 bytes of SHA-256, hex), CSR, OS, architecture, version, time, code hash |
| `approved/<id>.json`, `refused/<id>.json` | console | `{"by","at","fingerprint"}` |
| `enrolled/<id>.json` | collector | the request with `status: approved`, the approver and, if issued, the certificate |

## 2. Rules

| Rule | Text |
| --- | --- |
| BK-AE01 | A code is 128 random bits shown as six groups (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXXXX`), valid 30 minutes, created only by a console admin and recorded in the console's trail. Only its SHA-256 is written. |
| BK-AE02 | `possessio-sensor enroll` generates the Ed25519 key and the ECDSA P-256 client key on the server (never leaving it), and sends `{code, id, pub, csr, os, arch, version}` by POST to `/v1/enroll`, over TLS with the collector's key pin (BK-N62) and without a client certificate. |
| BK-AE03 | The collector accepts a request only with an existing, unexpired code and an id that is neither enrolled nor pending; it writes `pending/` and deletes the code (single use). The same request again (same id, code and key) answers pending; the code for any other id is refused. |
| BK-AE04 | Nothing is registered until an admin approves in the console, after checking the fingerprint the command printed on the server. The collector applies an approval only when its fingerprint matches the pending request; then it registers the key in the verifier, rewrites the `-keys` file, and moves the request to `enrolled/`. A refusal deletes the request. |
| BK-AE05 | When `-enroll-ca-cert/-enroll-ca-key` are set, the collector signs the CSR: CN = id, client authentication only, valid 30 days. The CA key must be kept off the shared directory. Without them, the sensor uses a certificate from the infrastructure CA. |
| BK-AE06 | The sensor polls `GET /v1/enroll?id=&code=` (the code is the poll secret) and writes the certificate only if it is for its own key. |
| BK-AE07 | With `-enroll-dir`, the collector's TLS verifies client certificates if given instead of requiring them, and one deny-by-default check wraps every route: a request without a verified certificate is refused (401) on any path, existing or not, except exactly `/v1/enroll`. Without `-enroll-dir`, TLS still requires the certificate and the same check stays in front of every route. The CA key file must not be readable by group or others. |
| BK-AE08 | Enrollment never touches fence operator keys or quorums (S-0017): those stay root-owned on each server. |
| BK-AE09 | Renewal: the minimal CA is its own root and the collector trusts it beside `-client-ca` (an infrastructure CA may forbid intermediates). A sensor whose `collector.renew` is true renews its certificate itself, inside the last 10 days, trying at most every 6 hours, by POST `/v1/enroll/renew` with a CSR, over the mTLS connection its current certificate opens. The collector issues a new 30-day certificate only for a verified certificate signed by its own minimal CA, for the same key and CN, while `enrolled/<id>.json` exists, and only inside the last 15 days; it updates the enrolled record. Without `renew`, certificates of the infrastructure CA stay the operator's job. |
| BK-AE10 | One command: `install.sh --collector URL --pin HEX --code CODE --id ID [--root DIR] [--log FILE] [--start]` checks the four values (all or none, strict patterns) before downloading anything, installs the signed packages, runs `possessio-sensor enroll` as the sensor's account, writes `sensor.json` (with `renew: true`, the web roots and access logs given or found, the old file kept as `.before-enroll`) and starts the sensor once approved. The console shows that line with `-sensor-install-url` (default: the installer of the latest release; https without shell characters) and, below it, the plain enroll command for a server that already has the sensor. |
| BK-AE11 | Production: `deploy/container/enroll.sh setup` (run by the wizard, idempotent) creates the minimal CA (P-256, 5 years, pathlen 0), puts its key only in the collector's secret (0400, the collector's account), creates the shared directory and a keys directory the collector may rewrite (copying the old `/etc/possessio/sensor-keys.json`), and writes `POSSESSIO_ENROLL=1` and `POSSESSIO_COLLECTOR_URL` to `host.env`. Only then does `start.sh` add `compose.enroll.yaml`; it computes the collector pin from the certificate in use at every start and refuses to start without a readable certificate or an https collector address. |

## 3. Threats

| ID | Threat | Mitigation | Rules |
| --- | --- | --- | --- |
| ST-383 | A leaked code enrolls an attacker's sensor | Single use, 30 minutes, admin approval with fingerprint check, trail in console and collector | BK-AE01, BK-AE03, BK-AE04 |
| ST-384 | A taken-over console approves an attacker's sensor | Approval only registers a data source; it gives no command over servers; every approval is in both trails | BK-AE04, BK-AE08 |
| ST-385 | Someone replaces a pending request with another key before approval | Approval carries the fingerprint the admin saw; the collector applies it only to the same fingerprint | BK-AE04 |
| ST-386 | The minimal CA key leaks | Off the shared directory, only in the collector's secret (0400); short-lived certificates; its own root, trusted only by the collector; infrastructure CA (step-ca) still possible | BK-AE05, BK-AE11 |
| ST-387 | The unauthenticated enroll endpoint is used to flood the shared directory | Strict sizes, id rule, a valid code needed before anything is written, at most 1000 records listed | BK-AE03 |
| ST-388 | Verify-if-given TLS lets a sensor without certificate send envelopes | Per-path check: envelopes and fence commands require a verified certificate | BK-AE07 |
| ST-389 | A man in the middle answers the enroll command | Collector key pin; a certificate for another key is refused | BK-AE02, BK-AE06 |
| ST-1080 | A stolen client certificate is kept alive forever by renewing it | Renewal only inside the last 15 days, for the same key (which never leaves the server), while the id is enrolled; removing the enrolled record stops it; each renewal is in the collector's trail | BK-AE09 |
| ST-1081 | A certificate from another CA is turned into a minimal-CA certificate through renewal | The collector renews only certificates its own minimal CA signed, checked against that CA | BK-AE09 |
| ST-1082 | The one-line command is altered or its values smuggle shell code | The installer checks the signed package list with the pinned key; every value is checked against a strict pattern before anything runs; the console refuses an install URL with shell characters; the code works once | BK-AE10 |
| ST-1083 | The console shows a stale collector address or pin and servers enroll with the wrong collector | The pin is computed from the certificate in use at every start; start refuses without it or without the address; a wrong pin fails closed on the server | BK-AE11 |

Pending: the collector asking the project's infrastructure CA (possessio-pki, step-ca) to issue the certificate instead of the minimal CA; a console action that removes an enrolled server (today: delete its enrolled record and its key).
