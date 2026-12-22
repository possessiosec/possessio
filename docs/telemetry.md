# Telemetry, audit trail and SIEM export

**English** · [Português (Brasil)](pt-BR/telemetry.md) · [Español](es/telemetry.md) · [简体中文](zh-Hans/telemetry.md)

`possessio-telemetry` takes what the suite records (gate decisions, guard events, deception audit, Coraza WAF matches, sensor and fence results, Tetragon runtime alerts, control plane bundle changes), turns it into one event shape without secrets, keeps a tamper-evident audit trail, and sends it to your SIEM over syslog. The rules are in [spec/suite/telemetry.md](../spec/suite/telemetry.md); the decision is [S-0019](../spec/suite/adr/S-0019-telemetry-and-siem-export.md).

## What leaves, and what never does

Every event has the schema [`possessio.telemetry/1`](../spec/suite/telemetry-event.v1.schema.json): id, time, tenant, source, type, severity, outcome, a typed reason (`proof.MISSING`, `waf.INTERRUPTED`, `tetragon.egress`) and a short list of attributes declared per type. Anything not declared is dropped and counted.

Never sent: tokens, DPoP proofs, keys, cookies, `Authorization`, request or response bodies, query strings, raw paths, certificates, process arguments, environment, Coraza matched data. Device ids, key thumbprints, certificate thumbprints, subjects and client addresses leave as pseudonyms (`p1:…`), an HMAC with your tenant key: the SOC can correlate them, nobody without the key can reverse them.

The gate never waits for the SIEM. If a SIEM is slow or down, events wait in a bounded queue and a disk spool per destination; what is lost is counted and reported (`telemetry.dropped`), and audit events stay in the local trail.

## Default installation: on from the start

The installer starts `possessio-telemetry` together with the rest of the stack: it creates its keys and certificates, reads the logs of the gate, the WAF and the sensor collector (read-only) and keeps the signed audit trail in `/srv/possessio/telemetry`. **Nothing leaves the server until you add a destination.** An older installation gets the same on its next update, with no command to run.

To point it at your SIEM:

1. Allow the way out from the protection server to the SIEM's address and port in the firewall ([outbound rules](network-egress.md)).
2. If the SIEM's certificate comes from a private CA, put that CA (PEM) in the empty file the installer left, and restart only the telemetry:

```bash
sudo install -m 0400 -o 65532 -g 65532 siem-ca.pem /etc/possessio/secrets/siem-ca
```

```bash
sudo docker restart $(sudo docker ps -q --filter label=possessio.component=telemetry)
```

   For a SIEM that asks for a client certificate, do the same with `siem-client-cert` and `siem-client-key`.
3. In the console, open **SIEM**, **Add destination**, and fill in transport (`tls` unless the SIEM has no TLS), host, port and format. With a private CA, write `secret:siem-ca` in "CA (reference)"; the client certificate goes as `secret:siem-client-cert` and `secret:siem-client-key`. A certificate from a public CA needs none of these.
4. Press **Validate** (connects and completes the handshake) and **Send test**, and look for the `telemetry.test` event in the SIEM.

Good to know:

- To limit which hosts a destination may use, fill `allowed_hosts` in `/etc/possessio/telemetry.json` (for example `[".siem.example.com"]`) and restart the telemetry. It starts empty: the operator chooses in the console.
- To turn it off, add `POSSESSIO_TELEMETRY=off` to `/etc/possessio/host.env` and run `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`. The protection keeps working without it, and the SIEM screen says it is not connected. Remove the line to turn it back on; keys, destinations and trail are kept.
- If the keys or certificates cannot be created (for example, internal certificates from SPIRE instead of the installer's CA), the stack starts without the telemetry and `start.sh` says what is missing.
- After a restart the telemetry continues each log from where it stopped, also when the file was rotated meanwhile. Only a crash may repeat the last few seconds.
- Alerts of the Tetragon installed on the host go to the SIEM too, with the service taken from the binary name. Only events of the Possessio policies, and of programs run by its services, are copied to the telemetry; the command lines of the rest of the server stay where they are.
- The certificates between the console and the telemetry are renewed by themselves, with those of the other services ([internal certificates](self-install.md#internal-certificates)).

To check the audit trail of the default installation:

```bash
sudo sh -c 'docker run --rm --network none --user 65532:65532 --entrypoint /possessio-telemetry \
  -v /srv/possessio/telemetry/audit:/audit:ro -v /etc/possessio/telemetry/audit.pub.pem:/audit.pub.pem:ro \
  "$(docker inspect -f "{{.Config.Image}}" "$(docker ps -q --filter label=possessio.component=telemetry)")" \
  verify-audit -dir /audit -id telemetry -key "$(sed -n "s/.*\"key_id\": \"\([^\"]*\)\".*/\1/p" /etc/possessio/telemetry.json)=/audit.pub.pem"'
```

## Deploy outside the default installation

1. Let the gate write its decision log to a file the service can read: `POSSESSIO_DECISION_LOG_FILE=/var/log/possessio/gate-decisions.log` (the default is stdout).
2. Keep Tetragon's JSON export at its default `/var/run/cilium/tetragon/tetragon.log`; the policies of BK-H31 live in `deploy/hardening/tetragon/`, and pods carry the label `possessio.component`.
3. Send the stdout of `possessio-waf serve` (S-0021) and the reference collector's output to files. Another Coraza filter can write its JSON audit log instead (input `coraza`).
4. Write the local configuration. Secrets are references: `secret:<name>` (the file `/run/secrets/<name>` of the container, not readable by group or others), `vault:<path>#<field>` and `kms:<id>` in production, `file:<absolute path>` only with `"lab": true`.

```json
{
  "tenant": "acme",
  "host": "telemetry-1.example.com",
  "lab": false,
  "pseudonym_key_ref": "vault:secret/data/possessio/telemetry#pseudonym_key",
  "audit": { "dir": "/var/lib/possessio-telemetry/audit", "id": "tel-1", "key_id": "audit-2027",
             "signing_key_ref": "kms:possessio-audit-2027", "retention_days": 400 },
  "store": "/var/lib/possessio-telemetry/siem.json",
  "spool_dir": "/var/lib/possessio-telemetry/spool",
  "panel": { "listen": "10.0.10.5:8443", "cert_ref": "vault:secret/data/possessio/telemetry#tls_cert",
             "key_ref": "vault:secret/data/possessio/telemetry#tls_key",
             "client_ca_ref": "vault:secret/data/possessio/telemetry#panel_ca",
             "allowed_hosts": [".siem.example.com"] },
  "inputs": { "gate_log": "/var/log/possessio/gate-decisions.log", "waf": "/var/log/possessio/waf.log",
              "collector": "/var/log/possessio/collector.jsonl", "tetragon": "/var/run/cilium/tetragon/tetragon.log" }
}
```

5. Run `possessio-telemetry run -config /etc/possessio/telemetry.json`. The panel API listens only on the management address, with mTLS; the operator is the client certificate's subject.

Vault and KMS resolvers are plugged in by the deployment (they are interfaces in this release). For a lab, `possessio-telemetry gen-audit-key -out audit.key > audit.pub` creates the Ed25519 checkpoint key.

## Configure SIEM destinations from the panel

```bash
curl --cert operator.pem --key operator.key --cacert panel-ca.pem \
  -H 'Content-Type: application/json' -X POST https://10.0.10.5:8443/v1/siem/destinations \
  -d '{"id":"splunk","enabled":true,"transport":"tls","host":"sc4s.siem.example.com","port":6514,"format":"json","ca_ref":"vault:secret/data/possessio/siem#ca"}'
```

- `GET /v1/siem/destinations` lists them with alerts; `GET`, `PUT` and `DELETE /v1/siem/destinations/{id}` need `If-Match` with the version returned in `ETag`.
- `POST …/{id}/validate` checks the configuration and, for TCP and TLS, connects and completes the handshake. `POST …/{id}/test` sends one `telemetry.test` event to that destination only. Both are limited to one call per second per operator and to `allowed_hosts`.
- TLS is the default. `tcp` and `udp` need `"allow_plaintext": true`; the panel shows `plaintext_transport` and a warning event repeats every hour.
- Removing the last destination that takes audit events shows `audit_export_off`.
- Every change is an audit event with the operator, the fields changed and the digests before and after, and it is delivered to the destinations still in force **before** the change takes effect. A change needs only the panel's credential; whoever holds it can move the logs, which is risk ST-154.

Per destination you choose `format` (`json`, `cef`, `leef`, `ocsf`), `facility` (default 20, `local4`), `min_severity`, `sources` (empty means all but `deceive`; deception events go only where `deceive` is listed), `types` (prefixes such as `waf.`), `server_name`, `ca_ref` (pinned CA), `client_cert_ref` and `client_key_ref` (mTLS), `max_message`, `queue_size`, `spool_bytes`.

## Audit trail

Audit-class events (panel changes, deception mode changes, fence commands, bypass findings, Tetragon kprobe alerts, broken chains) are appended to a local trail before they are exported. Each line chains the previous hash, in the same format as the gate decision log; every 1000 lines or 5 minutes an Ed25519 checkpoint is written and sent to the SIEM as `audit.checkpoint`.

```bash
possessio-telemetry verify-audit -dir /var/lib/possessio-telemetry/audit -id tel-1 -key audit-2027=audit.pub
```

It reports the first broken line. Truncation after the last local checkpoint is found by comparing with the last `audit.checkpoint` your SIEM holds. Alarm in the SIEM when `telemetry.heartbeat` (every minute) or `audit.checkpoint` (at least every 5 minutes while there is activity) stop arriving.

## SIEM examples

These are starting points. None was tested against a running instance of the product; confirm field mapping with your SIEM team before a pilot.

### Splunk (JSON over TLS)

Receive with Splunk Connect for Syslog (SC4S) or a heavy forwarder with a TLS TCP input, and parse MSG as JSON.

```ini
# inputs.conf on a heavy forwarder
[tcp-ssl:6514]
sourcetype = possessio:telemetry
[SSL]
serverCert = /opt/splunk/etc/auth/siem.pem
requireClientCert = false
# props.conf
[possessio:telemetry]
KV_MODE = json
TIME_PREFIX = "ts":"
TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%3NZ
```

Destination: `{"id":"splunk","transport":"tls","host":"hf.siem.example.com","port":6514,"format":"json"}`.

### OCSF consumers (Amazon Security Lake, Splunk, Elastic, Google SecOps and others)

`format: "ocsf"` sends each event as one OCSF 1.10.0 object in JSON inside the same RFC 5424 frame. The gate decision arrives as HTTP Activity (4002), WAF, sensor, fence, runtime and audit-chain alarms as Detection Finding (2004), everything else as Base Event (0); the full mapping is in [spec/suite/telemetry.md §7.1](../spec/suite/telemetry.md). Strip the syslog header in the relay (or take the message part) and hand the JSON to the OCSF input as is. Fields with no OCSF home stay in `unmapped` under the catalog name, so a search that worked on the JSON format still finds them there.

### IBM QRadar (LEEF 2.0)

Create a log source of type *Universal LEEF* with protocol *TLS Syslog* on port 6514. Event id is the `type`, category the `cat` attribute, time `devTime` with the declared `devTimeFormat`.

If an rsyslog relays LEEF on the way, set `global(parser.escapeControlCharacterTab="off")` there: by default rsyslog stores the tab delimiter as `#011` (seen in the integration test).

Destination: `{"id":"qradar","transport":"tls","host":"qradar.siem.example.com","port":6514,"format":"leef"}`.

### Micro Focus ArcSight (CEF)

Use a SmartConnector *Syslog Daemon* with TLS (raw TCP over TLS). Header: vendor `Possessio`, product `Possessio <source>`, signature id = event type, name = reason, severity 0 to 10. Attributes arrive as vendor keys such as `possessioRoute`.

Destination: `{"id":"arcsight","transport":"tls","host":"arcsight.siem.example.com","port":6514,"format":"cef"}`.

### Elastic (JSON)

Elastic Agent or Filebeat with the syslog input over TLS, then decode the message as JSON.

```yaml
filebeat.inputs:
  - type: syslog
    format: rfc5424
    protocol.tcp:
      host: "0.0.0.0:6514"
      ssl.enabled: true
      ssl.certificate: /etc/filebeat/siem.pem
      ssl.key: /etc/filebeat/siem.key
    processors:
      - decode_json_fields: { fields: ["message"], target: "possessio" }
```

### Microsoft Sentinel

Sentinel takes syslog through the Azure Monitor Agent on a Linux forwarder. Run rsyslog there with a TLS listener (`imtcp` with `gtls`, octet-counted framing), and either send `format: cef` to the *Common Event Format via AMA* connector, or `format: json` to a custom table through a data collection rule.

```text
module(load="imtcp" StreamDriver.Name="gtls" StreamDriver.Mode="1" StreamDriver.Authmode="anon")
global(DefaultNetstreamDriverCAFile="/etc/rsyslog.d/ca.pem" DefaultNetstreamDriverCertFile="/etc/rsyslog.d/fwd.pem"
       DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/fwd.key")
input(type="imtcp" port="6514")
```

Destination: `{"id":"sentinel","transport":"tls","host":"fwd.siem.example.com","port":6514,"format":"cef"}`.

## Troubleshooting

- `GET /v1/health` shows the drop counters and, per destination, sent, spooled and queued counts and whether it is connected.
- `validate` returning `failed` with TLS: check `server_name` against the SIEM certificate and `ca_ref`.
- No Tetragon events: the pod lacks the `possessio.component` label, or the policy name does not start with `possessio-`.
- `audit.chain_broken` from `gate`: a line of the gate decision log was edited or removed; investigate before anything else.

For an example of the OCSF payload before adding a destination, open **SIEM and
syslog → OCSF sample preview** in the console. It offers synthetic HTTP activity,
detection finding and base events generated by the same formatter used for
delivery. It works without a configured destination and never saves, sends, or
reads real events. The preview is the JSON body, not the syslog transport frame.
