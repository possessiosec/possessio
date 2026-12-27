# Applications per edge: the ceiling of 128 (`BK-CD92`)

**English** · [Português (Brasil)](apps-ceiling.pt-BR.md)

Rule: [BK-CD92](container-delivery.md) (applications), [BK-BAN33, BK-BAN39](edge-ban.md) (ban by host name).
Code: `go/applimit/`, `deploy/container/lib/apps-max.sh`. Tests: `go/applimit/applimit_test.go`,
`deploy/container/test/apps-ceiling.test.sh`, `go/console/apps_ceiling_test.go`, `go/gate/apps_ceiling_test.go`,
`go/ban/scoped_groups_test.go`. Measurement: [deploy/lab/apps-ceiling](../../deploy/lab/apps-ceiling/README.md).

## 1. Why 128

The old limit of 9 was only in the patterns that read `apps.env` (one digit) and in the console. No port, Envoy
cluster name or file name comes from the index: a cluster is `app_<name>`, each relay is its own container on port
8080, the gate has no route cap, and a license only warns above what it allows (BK-LC10). 128 covers one edge in
front of a real legacy estate and keeps the per-application costs below bounded:

| Cost per application | Where | At 128 |
| --- | --- | --- |
| About 4.6 KB of `envoy.yaml` (virtual host, cluster, route) | `apps.sh render` | about 640 KB |
| One relay container with a 64 MiB limit, when the relay is on | `compose.relay.yaml` | up to 8 GiB of limits |
| One route in `possessio-gate.json` | gate `ParseConfig` | see the benchmark in the measurement |
| One name in the ban by host, when the ban is scoped | Cloudflare custom rules | 2 rules per address instead of 1 |

## 2. Limits that broke above 9, and what replaced them

| Limit | Before | Now |
| --- | --- | --- |
| Key pattern `POSSESSIO_APP_n_*` | `[1-9]` in `apps.sh`, `wizard.sh`, `guard.sh`, `keep_gate`, `trap suggest` | 1 to 3 digits, no leading zero, index checked against the ceiling |
| Order | `sort.Strings` (`APP_10` before `APP_2`) | numeric, file order everywhere |
| Virtual hosts handed to awk | one environment variable: Linux stops at 128 KiB (`MAX_ARG_STRLEN`), about 35 applications | a file next to the output |
| Console reading `apps.env` | 64 KiB | 256 KiB |
| Console application preview body | 16 KiB | 128 KiB |
| Ban host list (`POSSESSIO_BAN_CF_HOSTS`) | 32 names, one rule | 128 names, split into groups of rules (BK-BAN39) |

## 3. Threats

| ID | Threat | Mitigation | Rules | Risk |
| --- | --- | --- | --- | --- |
| ST-1255 | A list of host names too long for one Cloudflare rule turns a scoped ban into a zone ban, or a ban is silently dropped | names split into groups that each fit 2048 characters, fair share of the 10 rules, zone fallback only without room and with a warning, refusal when one address would need more than 10 rules | BK-BAN33, BK-BAN34, BK-BAN39 | Low |

A `POSSESSIO_APPS` of 129, an index above 128 or one with a leading zero is refused before any file is written, so a
typo never produces a half-written edge.
