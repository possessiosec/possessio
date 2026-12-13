# possessio CLI

**English** · [Português (Brasil)](README.pt-BR.md)

> Status: **in development** (milestones M1 and part of M4). Spec: [`spec/suite/cli.md`](../../spec/suite/cli.md), decision [S-0007](../../spec/suite/adr/S-0007-cli-safe-defaults.md).

No runtime dependency besides `possessio-server`. Build with `./gradlew :possessio-cli:installDist` and run `java/cli/build/install/possessio/bin/possessio`.

## `possessio init`

| Command | What it does | Rules |
|---|---|---|
| `init` | Wizard: asks what exists, shows the recommended architecture and the difference with its risks, generates only after an explicit yes, writes `ARCHITECTURE.md` | BK-L16..L19 |
| `init --profile lab [--host h] [--layout l1\|l2\|l3]` | Compose stack (gate, Redis, PostgreSQL, Keycloak, step-ca, Envoy, sample API and web app), `possessio-gate.json`, Envoy config that fails closed and strips identity headers, mobile app config with two SPKI pins, lab PKI | BK-L10, BK-L12..L15 |
| `init --profile production --kms-ca <uri> --kms-assertion <uri>` | External secrets and KMS/HSM references only; refuses without both KMS URIs or without `possessio.lock`; images only by digest from the lock; never the preview channel | BK-L11, BK-L40, BK-L42 |
| `init --adopt <url> --owner <team> [--expires-days n]` | Adds a route in `monitor` with owner and expiry (default 14, maximum 30 days) | BK-L13, BK-L33, BK-X4 |
| `init --from possessio.yaml` | Replays the saved answers without questions (CI) | BK-L26 |

Lab material: every subject carries `LAB`, validity at most 30 days, device CA (root and two overlapping intermediates) separate from the infrastructure CA, empty CRLs without Issuing Distribution Point. Private keys go to `secrets/` and passwords to `.env`, both added to `.gitignore`, mode 600.

## `possessio doctor`

Read-only. Human output or `--json`, exit code 1 on any failed check, 2 on usage or configuration errors. Every message passes through a redactor (tokens, proofs, cookies, private keys).

| Check id | Rule |
|---|---|
| `crl.present`, `crl.idp`, `crl.signature`, `crl.next-update`, `revocation.time` | BK-L20, BK-A40 |
| `pki.intermediate-overlap`, `pki.client-chain` | BK-L20 |
| `inventory.owner`, `inventory.expiry` (60, 30, 7 days) | BK-A41, BK-A42 |
| `adapter.fail-mode`, `adapter.identity-headers`, `adapter.xfcc` (Envoy) | BK-L21, BK-X13, BK-E11 |
| `images.digest`, `images.lock` | BK-H21, BK-L42 |
| `container.user`, `container.read-only`, `container.capabilities`, `container.no-new-privileges`, `container.seccomp`, `container.third-party` (compose) | BK-H11, BK-H12 |
| `running.*` (same checks plus `running.image-digest`, from `docker inspect`: `--inspect <file>` or `--probe`) | BK-H11, BK-H12, BK-H21 |
| `runtime.tetragon`, `runtime.falco`, `runtime.shirudo` (host paths under `--host-root`, default `/`, or containers) | BK-H31, BK-H33 |
| `modes.expiry`, route report with owner and days to expiry | BK-X4, BK-L24 |
| `gate.config-sync` (`possessio-gate.json` against `possessio.yaml`) | BK-X6 |
| `clock.drift` (HTTP `Date` of components that declare `clock_url`) | BK-E47 |

`doctor --probe` (BK-L22, BK-L23) sends forged `x-forwarded-client-cert`, `Possessio-Context` and `X-Possessio-*`, a DPoP and a Bearer token bound to a lab key generated on the spot, a TCP connect to each declared backend and a non-public `Host`. It refuses to send anything if any target is outside `probe.hosts` and the route hosts, and marks every request with `Possessio-Doctor` and `X-Request-Id`.

## `possessio edge render`

`edge render --target envoy|nginx|kong|f5xc [--ext-authz grpc|http] [--layout l1|l2|l3] [--out dir | --stdout]`
writes the edge TLS terminator from the routes and the `edge` section of `possessio.yaml` (BK-L46..L49): mTLS
with the device CA and CRL (refuses a CRL with IDP), client certificate required per host or per route, forged
identity headers removed, trusted XFCC or certificate header, mTLS link to the gate adapter, fail closed. Golden
files in `src/test/resources/edge/golden`; `tools/edge/validate.sh` runs `envoy --mode validate` and `nginx -t`.
Spec: [`spec/suite/adapters.md`](../../spec/suite/adapters.md).

## Not yet

Discovery (BK-L27..L32), layout L4 generation, the signed release channel with cosign, SLSA and SBOM verification, `upgrade` and `mirror` (BK-L40, BK-L41, BK-L43..L45), the would-deny rate of `monitor` routes from telemetry, and checks for non-Envoy adapters.
