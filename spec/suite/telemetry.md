# Telemetry and audit

**English** · [Português (Brasil)](telemetry.pt-BR.md)

> Draft 0.1.0 · 2026-11-28 · specified and implemented in `go/telemetry` and `go/audit`. Decision: [S-0019](adr/S-0019-telemetry-and-siem-export.md) (proposed). Open choices: [telemetry-questions.md](telemetry-questions.md).

## 1. Why

Every component of the suite already decides with typed reasons and keeps some local record: the gate writes a hash-chained decision log (BK-X31), the guard emits events with declared fields only (BK-G92), deception audits every mode change (BK-V17), the sensor and the fence ship signed envelopes to the collector (BK-N60, BK-N121), the control plane logs every bundle change (BK-R15). None of them reaches the organization's SIEM in one shape, and each one that tried would have to solve the same problems again: never leaking a secret, never slowing the request path, never losing an event silently, and proving later that the trail was not edited.

This component does that once. It gives every source one versioned event, one redaction rule, one non-blocking bus, one tamper-evident audit trail and one syslog exporter, configured from the control panel. Runtime detection from Tetragon (S-0011, BK-H31) enters the same pipeline and leaves by the same syslog.

```mermaid
flowchart LR
    gate["gate<br/>decisions"] --> bus
    guard["guard<br/>BK-G92 events"] --> bus
    deceive["deceive<br/>BK-V17 audit"] --> bus
    coraza["Coraza JSON<br/>audit log"] --> ing["ingestors<br/>strict JSON"]
    col["collector<br/>sensor + fence"] --> ing
    tet["Tetragon JSON<br/>export"] --> ing
    glog["gate decision<br/>log file"] --> ing
    panel["panel API<br/>SIEM destinations"] --> bus
    ing --> bus["bus<br/>allowlist, pseudonyms,<br/>never blocks"]
    bus --> trail[("audit trail<br/>hash chain +<br/>Ed25519 checkpoints")]
    bus --> d1["destination 1<br/>queue + spool"] --> s1["SIEM (TLS)"]
    bus --> d2["destination 2<br/>queue + spool"] --> s2["SIEM (TLS)"]
```

## 2. Event model (`BK-T1x`)

| ID | Rule |
|---|---|
| BK-T10 | Every event follows schema `possessio.telemetry/1` ([telemetry-event.v1.schema.json](telemetry-event.v1.schema.json)): `v` (1), `id` (128 random bits, base64url), `ts` (RFC 3339, UTC, milliseconds), `tenant`, `source`, `type`, `severity` (RFC 5424 name), `outcome`, `reason`, `component`, `host` and `attrs` (a flat map of string, integer or boolean). No other member is allowed. Adding an optional attribute keeps version 1; renaming or removing anything is version 2, and the exporter emits both for one release. |
| BK-T11 | `reason` is a typed code `family.CODE`, never free text. The gate's reasons go through verbatim (`proof.*`, `token.*`, `binding.*`, `device.*`, `config.*`, guard and module reasons); the families this component adds are in §4. A source that hands over something that is not a code gets `telemetry.UNKNOWN_REASON` and the original is dropped. |
| BK-T12 | Each event type has a default severity (§4). Severity is the RFC 5424 scale: 0 emergency to 7 debug. |
| BK-T13 | Delivery is at least once. `id` is stable across retries and spool replays, so the SIEM can deduplicate. |
| BK-T14 | `source` is one of `gate`, `guard`, `waf`, `sensor`, `fence`, `deceive`, `tetragon`, `panel`, `audit`, `telemetry`, `bundle`; `type` is `source.name` in lower case. |
| BK-T15 | The telemetry component adds two optional attributes from a fixed table of its own, never from the source: `attack`, the MITRE ATT&CK technique (v20.1), and `cwe`, the CWE weakness (5.0, comma separated when several). The table keys on the exact reason, then the reason family (`proof`, `binding`, `token`, `device` as T1550.001; `dbsc`, `bsig` as T1550.004), then the type; for `waf.match` the CWE comes from the CRS attack tags and the local rule ids. An `attack` or `cwe` the source sends is a field drop. An event without an entry leaves without them. The values follow [attack-cwe-coverage.md](attack-cwe-coverage.md). |

## 3. Never secrets (`BK-T2x`)

| ID | Rule |
|---|---|
| BK-T20 | Each event type declares the attributes it may carry (§4). Anything else is dropped before the event is queued and counted (`telemetry.dropped`, cause `field`). The following never leave, whatever a source hands over: access tokens, refresh tokens, DPoP proofs, keys of any kind, cookies, `Authorization`, request and response bodies, query strings, raw paths, certificates, process arguments, environment variables, working directories, Coraza matched data and rule messages. |
| BK-T21 | Every string value is at most 256 bytes of valid UTF-8 without control characters. A value that looks like a secret even though its field is allowed (compact JWS or JWT, PEM block, `Bearer ` or `DPoP ` prefix, a JWK with `d`) is dropped and counted (cause `secret`). The allowlist is the rule; the heuristic is a second line. |
| BK-T22 | Device id, `jkt`, `x5t#S256`, subject, client and peer addresses are pseudonymized: `p1:` + base64url of the first 16 bytes of HMAC-SHA-256 with the tenant's pseudonym key over `possessio-pseudo/1`, the kind and the value, separated by a zero byte. The same value and key give the same pseudonym, so the SOC can correlate; nobody without the key can reverse it. The key is read by reference from KMS or Vault (BK-H40, BK-H41); rotating it changes every pseudonym and is itself an audit event. The gate log's unkeyed `sub_hash` never leaves: an unkeyed hash of a small identifier space (a national id number) is reversed by enumeration. |
| BK-T23 | A test feeds known canary secrets through every source and every format and fails if any byte of them reaches a destination (TT-05). |

## 4. Event types and reasons

| Type | Default severity | Attributes (pseudonymized in *italics*) |
|---|---|---|
| `gate.decision` | info (allow), notice (deny), warning (5xx) | `rid`, `caller`, `method`, `route`, `mode`, `decision`, `status`, `config`, *`jkt`*, *`device_id`*, *`x5t`*, *`sub`* |
| `guard.event` | notice | `kind`, `application`, `release`, `subject`, `detail`, `path` (declared contract path only) |
| `waf.match` | notice, warning when it would block in `monitor`, error when it blocks in `enforce` | `tx`, `rules` (ids, comma separated), `tags`, `waf_severity`, `blocking`, `interrupted`, `engine` (`monitor` or `enforce`), `status`, `method`, *`client_ip`* |
| `waf.mode_change` | warning | `from`, `to` |
| `waf.alarm` | alert | `alarm`, `mode` |
| `sensor.bypass_detected` | alert | `sensor`, `port`, `via` (`connection` or `access_log`), `count`, *`remote`* |
| `sensor.alarm` | warning | `sensor`, `alarm`, `from`, `to` |
| `sensor.envelope_refused` | warning | `sensor` |
| `fence.command` | notice, warning when refused | `sensor`, `action`, `result`, `port`, `plan_hash` |
| `fence.alarm` | alert | `sensor`, `alarm`, `port` |
| `deceive.mode_change` | notice, alert when `alarm` | `route`, `from`, `to`, `actor`, `alarm` |
| `deceive.attack_cost` | info; one per ended deception session, always an estimate (attack-cost.md BK-Z45) | `route`, `source_class`, `stage`, `tactics`, `requests`, `bytes`, `held_ms`, `dwell_ms`, `maze_pages`, `maze_nodes`, `maze_depth`, `hidden_followed`, `blind_probes`, `dumps`, `catalog_queries`, `catalog_rows`, `est_tokens`, `est_tokens_ctx`, `multiplier_x100`, `our_cost_ms`, `estimate` |
| `tetragon.process_exec` | warning | `binary`, `namespace`, `pod`, `node`, `container` |
| `tetragon.process_kprobe` | alert | `policy`, `function`, `action`, `binary`, `namespace`, `pod`, `node`, `container`, `dst_port`, *`dst_ip`* |
| `bundle.sync` | notice, warning for refusals and loosening, alert when stale | `event`, `version`, `prev_version`, `digest`, `diff`, `loosening`, `signers`, `deadline`, `loosened` (read from the gate decision log, where BK-R15 already chains them; not copied to this trail) |
| `audit.checkpoint` | notice | `trail`, `at_seq`, `at_hash`, `key`, `sig` |
| `audit.chain_broken` | critical | `trail`, `line` |
| `panel.siem_destination_changed` | notice, warning for plaintext or removal | `actor`, `destination`, `op`, `fields`, `before`, `after`, `version` |
| `panel.siem_change_refused` | warning | `actor`, `destination`, `op` |
| `panel.siem_test` | info | `actor`, `destination`, `result` |
| `telemetry.heartbeat` | info | `destinations`, `uptime_s` |
| `telemetry.dropped` | warning | `cause`, `count`, `destination` |
| `telemetry.plaintext_destination` | warning | `destination`, `transport` |
| `telemetry.ingest_error` | warning | `input`, `count` |
| `telemetry.test` | info | `destination` |
| `history.freeze` | notice | `id`, `trigger`, `subject`, `session`, `lines`, `digest`, `hold_until` (subjects are `h1` pseudonyms of the history key, S-0043) |
| `history.freeze_capped` | warning | `trigger`, `count` |
| `history.checkpoint` | info | `at_seq`, `at_hash`, `key`, `sig` |
| `history.capacity` | warning | `what` (`memory`, `pending`, `disk`, `stopped`, `refused`), `count` |
| `history.purge_failed` | alert | `cause` |
| `history.source_chain_broken` | alert | `source`, `line` |
| `advisor.call` | info | `feature`, `cached`, `tokens_in`, `tokens_out` |
| `advisor.call_failed` | warning | `feature`, `reason` |
| `advisor.draft` | info | `feature`, `validator` |
| `advisor.draft_rejected` | notice | `feature`, `validator` |
| `advisor.budget` | warning | `feature`, `reason` |
| `egress.finding` | warning | `rid`, `application`, `route`, `relation`, `result`, `identity`, `holder`, `owner` (`holder` and `owner` are HMACs of the output guard's key, S-0038) |

Reason families added here: `waf.RULE_MATCH`, `waf.WOULD_BLOCK`, `waf.INTERRUPTED`, `waf.MONITOR_TO_ENFORCE`, `waf.ENFORCE_TO_MONITOR`, `waf.MODE_FILE_UNREADABLE`, `waf.MODE_COMPILE_FAILED`, `waf.POSITIVE_KEY_MISMATCH`, `waf.POSITIVE_NO_FILE_TYPES`, `bundle.<event>`, `tetragon.<policy name without the possessio- prefix>` (for example `tetragon.unexpected-exec`), `tetragon.PROCESS_EXEC`, `sensor.BYPASS`, `sensor.<alarm>`, `fence.<result or alarm>`, `deceive.<from>_TO_<to>`, `audit.CHECKPOINT`, `audit.CHAIN_BROKEN`, `panel.CREATE`, `panel.REPLACE`, `panel.DELETE`, `panel.REFUSED`, `telemetry.HEARTBEAT`, `telemetry.DROPPED`, `telemetry.PLAINTEXT`, `telemetry.INGEST_ERROR`, `telemetry.TEST`, `telemetry.UNKNOWN_REASON`, `history.<TYPE>`, `advisor.<TYPE>`. Format: `^[a-z][a-z0-9_]*\.[A-Za-z0-9_.-]{1,96}$`.

## 5. Bus (`BK-T3x`)

| ID | Rule |
|---|---|
| BK-T30 | `Emit` never blocks, never returns an error and never panics into the caller. Its queue is bounded (default 65 536); when full, the event is dropped and counted per source and cause. The gate never waits on the SIEM, and a telemetry failure never changes a decision (BK-G90). |
| BK-T31 | Drop counters only grow. Every 60 s, a `telemetry.dropped` event goes out for each cause that dropped anything since the previous report, with that count; the counters are also in the health endpoint. A loss is never silent. |
| BK-T32 | Each destination has its own queue and its own spool, so a slow or unreachable SIEM never delays another destination or the trail. |
| BK-T33 | A `telemetry.heartbeat` goes to every destination every 60 s, so the SIEM can alarm on silence (ST-148). |

## 6. Audit trail (`BK-T4x`)

| ID | Rule |
|---|---|
| BK-T40 | Audit-class events (`audit.chain_broken`, `panel.*`, `deceive.mode_change`, `fence.*`, `tetragon.process_kprobe`, `sensor.bypass_detected`) are appended to the local audit trail before they are queued for export. The line format is the gate decision log's (BK-X31): `{"v":1,"seq":n,…,"prev":p,"hash":h}` with `h` = base64url(SHA-256(`p` + LF + the line up to `prev`)). One verifier checks both. |
| BK-T41 | Every 1000 lines or 5 minutes, whichever comes first, the trail writes a checkpoint line signed with Ed25519 over `possessio-audit-checkpoint/1` LF trail id LF seq LF hash LF time. The signing key is used through a signer interface so it can stay in a KMS (BK-H40); the lab uses a key file. Each checkpoint is exported as `audit.checkpoint` to every destination that takes audit events, so the SIEM holds an anchor that a local editor cannot rewrite. |
| BK-T42 | `possessio-telemetry verify-audit` checks the chain from the genesis, every checkpoint signature and the order of checkpoints, and reports the first broken line. Deleting the tail after the last checkpoint is found by comparing with the last `audit.checkpoint` the SIEM holds. |
| BK-T43 | The trail rotates by size (default 64 MiB) into segments; a new segment continues the chain from the last hash. Retention (default 400 days) removes only whole segments whose lines are all covered by a checkpoint in a later segment; each removal is an audit line. Files are `0600` in a directory only the service user can write. |
| BK-T44 | When the gate decision log is ingested from a file, its chain is verified as it is read. A break raises `audit.chain_broken` (critical) and reading continues from the next valid line, so the SOC sees both the break and what follows. A gate restart is not a break: with `POSSESSIO_DECISION_LOG_FILE` the gate continues from the last complete line of that file (or of the newest rotated one), and only a line that holds its own link is adopted, so an edited or truncated tail still shows as a break. |

## 7. Syslog export (`BK-T5x`)

| ID | Rule |
|---|---|
| BK-T50 | Messages follow RFC 5424: `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] MSG`. PRI is facility (default `local4`, 20) × 8 + severity. TIMESTAMP is RFC 3339 UTC with microseconds. HOSTNAME (≤ 255), APP-NAME (`possessio-<source>`, ≤ 48), PROCID (≤ 128) and MSGID (the event type, ≤ 32) are printable US-ASCII without space, `-` when empty. Structured data is one element `possessio@<PEN>` with `v`, `id`, `tenant`, `source`, `type`, `reason`, where `"`, `\` and `]` in values are escaped with `\`. The enterprise number is configurable; the default 32473 is the documentation number of RFC 5612 until the project registers its own. The UTF-8 BOM before MSG is off by default and can be turned on per destination. |
| BK-T51 | The body (MSG) format is chosen per destination: **JSON** (default, the event itself), **CEF** (`CEF:0|Possessio|<product>|<version>|<type>|<reason>|<0-10>|ext`, with `\|` and `\\` in the header and `\=`, `\\`, `\n`, `\r` in extension values) or **LEEF 2.0** (`LEEF:2.0|Possessio|<product>|<version>|<type>|x09|attrs`, tab as declared delimiter; tab, CR and LF inside values are replaced by a space, `\|` and `\\` in the header) or **OCSF** 1.10.0 in JSON (§7.1). Each format has golden files and a fuzz test that proves one event is always one record. |
| BK-T52 | Transport is chosen per destination: **TLS** (RFC 5425, default) with TLS 1.2 or later, the server certificate verified against the system roots or a pinned CA bundle, a server name that must match, and an optional client certificate (mTLS) whose key is read by reference; **TCP** with octet counting (RFC 6587 §3.4.1, never LF framing); **UDP** (RFC 5426, one message per datagram, at most 2048 bytes by default; longer messages are cut and counted). TCP and UDP are plaintext and are accepted only with `allow_plaintext: true`; the panel shows a standing alert and `telemetry.plaintext_destination` repeats every hour. |
| BK-T53 | Each destination has a bounded memory queue (default 10 000 events) and a bounded disk spool (default 256 MiB, `0600`). On a write error the connection is closed, the event goes to the spool, and reconnection backs off exponentially from 1 s to 60 s with jitter. After reconnecting, the spool is sent first, in order. A full spool removes its oldest segment and counts the events lost; audit events stay in the trail, which is the record of reference. UDP has no spool. |
| BK-T54 | Each destination filters by minimum severity, by sources and by type prefixes. `deceive` events go only to destinations that list `deceive` in their sources explicitly (BK-T71). |
| BK-T55 | Up to 16 destinations, each independent. A destination host comes only from the panel configuration, never from event content. |

### 7.1 OCSF body (`BK-T9x`)

| ID | Rule |
|---|---|
| BK-T90 | `format: "ocsf"` writes the body as one OCSF event in JSON, schema version 1.10.0, on one line. The RFC 5424 header and structured data stay as in BK-T50, so a relay still routes by type. |
| BK-T91 | Three classes only. `gate.decision` is **HTTP Activity** (4002, category 4): `activity_id` from the method (Get 3, Post 6, Patch 9, others 99), `http_request.http_method` and `uid` (the request id), `http_response.code`. `waf.match`, `waf.alarm`, `sensor.bypass_detected`, `sensor.alarm`, `fence.alarm`, `tetragon.process_kprobe`, `audit.chain_broken`, `history.source_chain_broken` and `history.purge_failed` are **Detection Finding** (2004, category 2, activity Create) with `finding_info.uid` (the event id), `title`, `types` and, for the WAF, `analytic.uid` with the rules. Every other type is **Base Event** (0, activity Other): no class is claimed that the event cannot fill. `type_uid` is `class_uid` × 100 + `activity_id`. |
| BK-T92 | `metadata`: `version` 1.10.0, `product` (name and vendor Possessio, version, `feature.name` = source), `uid` = event id, `event_code` = type, `log_name` `possessio.telemetry`, `tenant_uid`. `time` is epoch milliseconds. `severity_id` from the syslog severity: emergency 6, alert and critical 5, error 4, warning 3, notice 2, info and debug 1. `status_detail` is the reason. |
| BK-T93 | The gate decision and the WAF match carry the `security_control` profile: `action_id` and `disposition_id` are allow → Allowed/Allowed, monitor-allow → Allowed/Logged, challenge → Denied/Challenge, deny → Denied/Blocked; WAF interrupted → Denied/Blocked, only matched → Observed/Detected. |
| BK-T94 | Nothing is added and nothing is lost: the OCSF body is built only from the clean event (BK-T20..T22), pseudonyms stay pseudonyms, and every catalog attribute that has no OCSF field goes to `unmapped` under its catalog name. A test runs every catalog type through the format and checks the class's required attributes, the `type_uid` rule and that no attribute is lost; the fuzz test of BK-T51 covers OCSF too. |

| ID | Threat | Mitigation | Rules | Risk |
| --- | --- | --- | --- | --- |
| ST-887 | The OCSF mapping drops an attribute or a pseudonym turns back into a raw value on the way to the SIEM | Built from the clean event only; unmapped keeps the rest; test over the whole catalog | BK-T94 | Low |
| ST-888 | A SIEM rule counts a monitor-allow as a clean allow, or a challenge as a block, and the analyst misreads an attack | Distinct dispositions (Logged, Challenge) and `status_id` Failure for every request that failed a check | BK-T93 | Low |
| ST-889 | A newer OCSF release renames a field and the SIEM silently drops events | Version pinned in `metadata.version`; the version and the classes are named here and changed only with a test | BK-T90, BK-T92 | Low |

## 8. Panel configuration (`BK-T6x`)

| ID | Rule |
|---|---|
| BK-T60 | The management API has `GET /v1/siem/destinations`, `POST /v1/siem/destinations`, `GET`, `PUT` and `DELETE /v1/siem/destinations/{id}`, `POST /v1/siem/destinations/{id}/validate` (configuration check and, for TCP and TLS, a connection and handshake) and `POST /v1/siem/destinations/{id}/test` (one `telemetry.test` event through the real pipeline of that destination). |
| BK-T61 | Request bodies are parsed with the strict parser (`jsonstrict`), at most 64 KiB; unknown members are refused. Errors are typed codes `siem.*` with the field name, never echoing the value. |
| BK-T62 | Secrets are stored by reference only: `secret:<name>` (BK-T82), `vault:<path>#<field>`, `kms:<key id>`, and `file:<path>` in the lab profile. A PEM block, a private key or a password inline in any field is refused (`siem.INLINE_SECRET`). Responses carry references, never secret material. |
| BK-T63 | Every change is an audit event (`panel.siem_destination_changed`) with actor, destination, operation, the names of the changed fields and the digests of the configuration before and after; a refused change is `panel.siem_change_refused`; `validate` and `test` are audited too. |
| BK-T64 | The API listens only on the management interface, with mTLS; the actor is the client certificate's subject. Writes need `If-Match` with the current version, so two operators never overwrite each other silently (`412` otherwise). |
| BK-T65 | A plaintext destination returns `alerts: ["plaintext_transport"]` in every response that shows it. Removing the last destination that takes audit events, or removing `audit` from its sources, returns `alerts: ["audit_export_off"]` and the change event is a warning: that is how an intruder would blind the SOC. |
| BK-T66 | `validate` and `test` only reach hosts that match the local `allowed_hosts` list when one is configured, and at most one call per second per actor, so the API is not a port scanner (ST-151). |
| BK-T78 | `POST /v1/siem/destinations/{id}/pause` and `/resume` switch `enabled` off and on with `If-Match`, as a versioned change announced to the destinations before it applies and audited with op `pause` or `resume`, like a replace (the console's SIEM screen, S-0041). |
| BK-T79 | A client certificate whose CN is in `panel.delegating_clients` (the console) may name, in `Possessio-Actor`, the operator it acts for; the actor then reads `<subject> via <operator>`. Any other client's header is ignored. The console records the same change in its own trail with the operator it authenticated. |
| BK-T67 | A destination change takes effect with the panel's own credential, with no local second signature (S-0019). Before it takes effect, `panel.siem_destination_changed` is delivered to the destinations still in force, so the SIEM that is about to lose the stream sees who moved it and where (digest); the change is a line of the hash-chained trail; a move from TLS to TCP or UDP keeps the plaintext alert of BK-T65. Accepted risk: ST-154. |
| BK-T82 | `secret:<name>` reads `<name>` from the container's secrets directory (`/run/secrets`, the Compose convention), also outside the lab. The name is closed (`[a-z0-9][a-z0-9-]{0,63}`, no slash, no dot) and the file is opened confined to that directory; it must not be readable by group or others, at most 64 KiB, not empty; errors never carry the value. A SIEM destination may use only names that start with `siem-` (`siem.SECRET_REF` otherwise), so whoever edits destinations never reaches the telemetry's own keys. |

## 9. Sources (`BK-T7x`)

| ID | Rule |
|---|---|
| BK-T70 | **Gate.** One `gate.decision` per decision with route, mode, decision, status, reason, caller, request id and configuration hash, and pseudonymized key, device, certificate and subject. In process through `gate.Options.Audit` (the adapter sits beside the chained decision log), or by ingesting the decision log file. |
| BK-T71 | **Deceive.** Emitting is out of band: it changes neither the response, its headers nor its timing, and runs after the decision. `deceive.*` events go only to destinations that name `deceive`, because ordinary operations logs are read by more people than the SOC. No event of another source says that a request was diverted. |
| BK-T72 | **Guard.** Each BK-G92 event becomes `guard.event`; `path` passes only when it is a declared contract path (it starts with `/` and holds no query), never a raw request path. |
| BK-T73 | **WAF.** The ingestor reads the log of `possessio-waf` (S-0021, BK-WAF20..WAF22: Coraza with CRS over `ext_proc`, `SecAuditEngine Off`): one `waf.match` per rule match with the rule id, CRS severity, transaction id (Envoy's `x-request-id`), whether the match decides a block (CRS inbound anomaly 949110 or 949111, or a disruptive rule outside the CRS range) and the mode in force (`monitor` or `enforce`, from the process's own mode lines); `waf.mode_change` when the mode changes (audit class) and `waf.alarm` when the mode file is unreadable or a mode does not compile. The path of the line never leaves. For deployments with another Coraza filter, the JSON audit log ingestor maps transactions the same way, without URI, headers, bodies, matched data or rule messages. |
| BK-T74 | **Sensor and fence.** The ingestor reads the reference collector's JSON lines (BK-N63): bypass findings, alarms, refused envelopes, fence results and alarms. Remote addresses are pseudonymized. Envelope content is never read here. |
| BK-T75 | **Tetragon.** The ingestor follows Tetragon's JSON export (`/var/run/cilium/tetragon/tetragon.log` by default) across rotation and truncation. It keeps `process_exec` and `process_kprobe` events whose pod carries the label `possessio.component`, which becomes `component`; a `process_kprobe` must come from a policy whose name starts with `possessio-`, and the rest of the name becomes the reason. Without Kubernetes, BK-T86. Everything else is ignored and counted. Never arguments, environment or working directory. The policies themselves live in `deploy/hardening/tetragon/` (BK-H31). |
| BK-T76 | Every ingested line is untrusted: parsed with `jsonstrict`, at most 256 KiB per line and depth 16; a malformed line is counted (`telemetry.ingest_error`) and never echoed. A followed file is read at most 4 MiB per poll, so a large backlog never sits in memory whole. |
| BK-T77 | Bundle changes (BK-R15), update decisions (BK-U44) and registry writes (BK-A32) use the same export with types `bundle.*`, `update.*` and `registry.*`, reserved here; their adapters come with those modules. |
| BK-T80 | **Device history.** The ingestor reads the events file of `possessio-history` (`inputs.history`, S-0043): `history.freeze`, `history.freeze_capped`, `history.checkpoint`, `history.capacity`, `history.purge_failed` and `history.source_chain_broken`, reason `history.<TYPE>`. Subjects and sessions arrive already pseudonymized with the history key, which is not the telemetry key; they pass as text. |
| BK-T81 | **LLM advisor.** The ingestor reads the events file of `possessio-advisor` (`inputs.advisor`, S-0067): `advisor.call`, `advisor.call_failed`, `advisor.draft`, `advisor.draft_rejected` and `advisor.budget`, reason `advisor.<TYPE>`. Events carry counts, feature names and validator names only; prompts and answers never reach telemetry (BK-LLM23, BK-LLM40). |
| BK-T88 | **Output guard.** The ingestor reads the findings of `possessio-egress` (`inputs.egress`, or `-egress-log`, which the Compose passes so `telemetry.json` stays readable by the previous release): `egress.finding`, reason `egress.<RELATION>` or `egress.<RESULT>`. An answer that observation let through is `monitor_allow`; one that was blocked, `deny`. A canary of another customer delivered to a verified user is `alert`, because the data did leave; unreadable answers and requests in quarantine are `notice`. Attributes `attack` and `cwe`: CWE-639, or CWE-306 when nobody was logged in. In OCSF it is a Detection Finding. The guard off, or a missing file, produces nothing and is not an error. |
| BK-T83 | **On by default.** The production Compose starts `possessio-telemetry` with the suite's hardening, the logs of the gate, the WAF and the collector mounted read-only, and only its own secrets. The management API listens on an internal network shared only with the console, with mTLS; the way out to the SIEM is a separate network. Never on `edge`, `core` or `kms`. With no destination configured, nothing leaves the server. |
| BK-T84 | **Protection never depends on telemetry.** The start of the stack creates, once and without replacing what exists, the pseudonym key, the composite audit key (with the verified image itself), the certificates from the internal CA and `telemetry.json`. If something is missing and cannot be created, or `POSSESSIO_TELEMETRY=off` is in `host.env`, the stack starts without the service, with a warning, and the console shows the SIEM as not configured. |
| BK-T85 | **Position across restarts.** For each followed log the service keeps, in `cursors.json` beside the destinations file, the position of the first unread line, the size and SHA-256 of the first bytes (at most 4 KiB) and the state of its parser. On start it resumes there. A file with another beginning, or shorter than the position, was rotated or truncated: the rest of the rotated file is read first when it is still beside the log uncompressed, then the current file from its beginning. The position is saved at most every 5 s and at shutdown, and only when every event read was sent, spooled or refused by a counter: a crash may repeat the last seconds, never skip them. While the queues do not drain for 30 s, reading waits. |
| BK-T86 | **Tetragon on the host.** An event without a pod is accepted as follows: `process_kprobe` of a `possessio-` policy, with `component` taken from the binary name without the `possessio-` prefix; `process_exec` only when the parent is a service of the stack (`possessio-*`, `envoy`, `postgres`, `redis-server`) and runs another binary, so processes of the host and healthchecks do not reach the SIEM. `container` carries the container ID prefix when Tetragon gives it. The service never mounts the export itself, which holds the command line of every process of the host: a root unit of the host copies only the lines above into a file of its own. |
| BK-T87 | **Certificate renewal.** The certificates of the panel and of the console's client are renewed by `certs.sh` with those of the other services (BK-CR01, [container delivery](container-delivery.md)), written into the same files. The service (every minute) and the console (at each call) load the new pair without a restart; a pair that does not match keeps the one in use. |

## 10. Tests

| ID | Test | Rules |
|---|---|---|
| TT-01 | An event outside the schema (extra member, wrong type, bad reason) is refused; every event the sources emit validates against the JSON Schema | BK-T10, BK-T11 |
| TT-02 | Attribute not declared for its type is dropped and counted | BK-T20 |
| TT-03 | JWT, PEM, `Bearer` and JWK values in allowed fields are dropped and counted | BK-T21 |
| TT-04 | Pseudonyms are stable per key, differ across keys and kinds, and never equal the input | BK-T22 |
| TT-05 | Canary secrets through gate, guard, Coraza, Tetragon, collector and every format reach no destination | BK-T23 |
| TT-06 | `Emit` with a stalled destination returns in bounded time; the gate decides with a blocked SIEM; drops are counted and reported | BK-T30, BK-T31, BK-T32 |
| TT-07 | Trail: altered, removed or reordered line is found at its number; checkpoint with a wrong signature or key is refused; chain continues across segments | BK-T40..T43 |
| TT-08 | Gate decision log with an edited line raises `audit.chain_broken` and reading goes on | BK-T44 |
| TT-09 | RFC 5424 golden: PRI, header fields, structured data escaping of `"`, `\`, `]`, NILVALUE | BK-T50 |
| TT-10 | JSON, CEF and LEEF golden files; fuzz shows one event is always one record and the escaping round-trips | BK-T51 |
| TT-11 | TLS to a local receiver: wrong CA refused, wrong name refused, pinned CA accepted, client certificate presented; octet counting framing parsed by the receiver | BK-T52 |
| TT-12 | TCP and UDP refused without `allow_plaintext`; UDP cuts at the limit and counts | BK-T52 |
| TT-13 | Receiver down: events spool, reconnect with backoff, spool sent first and in order; full spool counts the loss | BK-T53 |
| TT-14 | Filters by severity, source and type; `deceive` only where named | BK-T54, BK-T71 |
| TT-15 | Panel CRUD with strict JSON, unknown member refused, inline secret refused, `If-Match` required, every change audited | BK-T60..T64 |
| TT-16 | Plaintext and audit-off alerts; `validate` and `test` limited to `allowed_hosts` and rate limited | BK-T65, BK-T66 |
| TT-17 | `possessio-waf` log: matches, would-block in `monitor`, block in `enforce`, mode changes and alarms map to the right type, reason and severity; the path never leaves. Coraza JSON audit log: same, without URI, header, body or matched data | BK-T73 |
| TT-18 | Tetragon: only labelled pods, only `possessio-` policies, rotation followed, no arguments | BK-T75 |
| TT-19 | Collector lines: bypass, fence and alarms mapped; remotes pseudonymized | BK-T74 |
| TT-20 | Ingestors refuse oversized, deep and malformed lines without echoing them | BK-T76 |
| TT-21 | The change event reaches the old destinations before the change takes effect | BK-T67 |
| TT-22 | `cpsync.*` lines of the gate decision log leave as `bundle.sync` and are not copied to the telemetry trail | BK-T77, BK-R15 |
| TT-23 | Restart: no event sent twice or skipped; rotation and truncation while stopped; gate chain and WAF mode kept | BK-T85 |
| TT-24 | Host Tetragon without pod fields: component by binary; host processes, healthchecks and other policies ignored; the copy lets no other command line through | BK-T86 |
| TT-25 | Both sides reload and keep the pair in use when files do not match | BK-T87 |
| TT-26 | Every result of the output guard reaches a SIEM destination once, with severity, CWE and only catalog attributes; anything outside the list is ignored | BK-T88 |

## 11. Acceptance criteria

1. With every SIEM down, the gate's decision latency does not change and the drop counters say what was lost (BK-T30, BK-T31).
2. An event in any of the three formats is parsed by a stock receiver as one record with the right severity (BK-T50, BK-T51).
3. Editing or deleting a trail line is found by `verify-audit`, and truncating the tail is found against the last checkpoint in the SIEM (BK-T40..T42).
4. No test can make a token, proof, key, cookie, body or process argument reach a destination (BK-T20..T23).
5. Changing a destination to UDP needs `allow_plaintext`, shows an alert and is audited with the actor (BK-T52, BK-T63, BK-T65).
