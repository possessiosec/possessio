# Pinned OCSF source for offline export tests

Official source: https://github.com/ocsf/ocsf-schema, tag `1.10` (schema version `1.10.0`; `v1.10.0` is an upstream branch),
resolved commit `2d209039d9c476ab76e83fb58b6f99374d40a994`.
`manifest.json` records the immutable raw URL and SHA-256 of each unmodified
upstream file. `LICENSE` is the upstream Apache-2.0 license. No external service
receives source code or event data. Tests verify every recorded hash offline.
To reproduce the snapshot, fetch each manifest URL and check its SHA-256; test
execution never fetches anything and adds no package dependency.

The upstream files use the OCSF schema language, **not JSON Schema**.
`ocsf_schema_test.go` derives a bounded test validator directly from these files:

- Base Event (0), Detection Finding (2004), HTTP Activity (4002).
- Event/object inheritance, dictionary attribute types and scalar type aliases.
- Required fields, nested objects, arrays, integer/string/boolean types and
  enumerations for emitted attributes. The test checks class/category identity
  explicitly because class UIDs are assigned by OCSF category + class UID,
  rather than retaining the base event's inherited enum value 0.
- The most specific `at_least_one` constraint replaces its parent's constraint.
  HTTP Activity requires `http_request` or `http_response`; the product/feature
  entity requires `name` or `uid`.
- Only the exporter's declared `security_control` profile is selected. Other
  profiles are outside this validator's supported surface. `unmapped` must be
  an object; its arbitrary contents are not interpreted as OCSF attributes.
- Category/type UID relations and `metadata.version` are checked separately.

Limits: this is **not the official OCSF validator or a general certification**.
It does not implement all metaschema semantics, sibling-caption conventions,
regex/length/range checks, observables, extensions or other classes/profiles.
Only pinned objects needed by the three synthetic records are present. New
exported object types fail rather than silently receiving a general pass.
Recommended and optional attributes are not promoted to required.

`TestOCSFSchemaDeliveryThreeClasses` offers three synthetic telemetry events to
the real asynchronous Sender. Its ephemeral loopback TLS receiver requires and
verifies the client's certificate; Sender verifies the server CA/name. After
RFC 5424 framing is removed, received JSON is validated against the pinned
source. Missing metadata version is rejected for each received class. A second
table test rejects eight synthetic invalid mutations (required fields, nested
and scalar types, enums, category and type UID). This is local ingestion, not a
commercial SIEM compatibility test. The console preview remains untouched and
does not send.

Run from `go/`:

```sh
go test ./telemetry/syslog -run 'TestOCSFSchema' -count=1
```

The upstream NOTICE is preserved verbatim and hashed in the manifest.
