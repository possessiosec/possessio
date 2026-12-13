# possessio-enroll

Device enrollment service: the only writer of the device registry. The rules are in [`spec/suite/enroll.md`](../../spec/suite/enroll.md); this file is how to run it.

```
go build -o possessio-enroll ./cmd/possessio-enroll
```

## Listeners

**Public** (`POSSESSIO_ENROLL_LISTEN`, TLS 1.3 only). Every call carries `Authorization: DPoP <access token>` (or `Bearer`) and a `DPoP` proof for `POSSESSIO_ENROLL_PUBLIC_ORIGIN` + path. The token needs one of `POSSESSIO_ENROLL_SCOPES`. Bodies are strict JSON up to 64 KiB.

| Endpoint | Body | Device certificate in mTLS |
|---|---|---|
| `POST /v1/enroll/challenge` | empty | no |
| `POST /v1/enroll` | `challenge`, `csr` (base64 DER), and either `attestation` `{format, data}` or `deferred_format` | no |
| `POST /v1/enroll/attestation` | `challenge`, `format`, `evidence` (list of base64), `key_id` | yes |
| `POST /v1/enroll/renew` | `csr` of a new key | yes |
| `POST /v1/enroll/rebind` | empty; the proof is signed by the new DPoP key | yes |
| `POST /v1/devices/{id}/revoke` | empty; needs step-up, own devices only | no |

Refusals answer `{"error","reason"}` with the reason of `spec/suite/enroll.md` §4. A dependency that is down answers 503, never success.

**Operator** (`POSSESSIO_ENROLL_OPERATOR_LISTEN`, loopback only): `POST /v1/operator/devices/{id}/suspend|resume|revoke` with `{"actor","request_id"}`. It has no authentication of its own; reach it through an authenticated tunnel or sidecar.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `POSSESSIO_ENROLL_PUBLIC_ORIGIN` | required | Public https origin; the proof's `htu` is checked against it |
| `POSSESSIO_ENROLL_LISTEN` | `127.0.0.1:9443` | Public listener |
| `POSSESSIO_ENROLL_OPERATOR_LISTEN` | `127.0.0.1:9444` | Operator listener, loopback only |
| `POSSESSIO_ENROLL_TLS_CERT_FILE`, `_KEY_FILE` | required | Server certificate of the public listener |
| `POSSESSIO_ENROLL_JWKS_URI` or `_JWKS_FILE` | required | Keys of the identity provider |
| `POSSESSIO_ENROLL_TOKEN_ISSUER`, `_TOKEN_AUDIENCE` | required | Expected `iss` and `aud` of the access token |
| `POSSESSIO_ENROLL_SCOPES` | `possessio:enroll` | Scopes that authorize enrollment |
| `POSSESSIO_ENROLL_STEP_UP_CLAIM`, `_STEP_UP_VALUES` | `acr`, empty | How the identity provider marks step-up. With no values, nothing counts as step-up |
| `POSSESSIO_ENROLL_STEP_UP_MAX_AGE` | `5m` | Maximum age of the authentication (`auth_time`) for it to count as step-up. `0` does not check the age |
| `POSSESSIO_ENROLL_FIRST_DEVICE_STEP_UP` | `true` | Step-up also for a user's first device. `false` makes the first enrollment trust on first use |
| `POSSESSIO_ENROLL_DEFERRED_FORMATS` | the formats with a configured verifier | Formats that may attest the installed key after enrollment. Naming a format with no verifier configured is a start-up error |
| `POSSESSIO_REGISTRY`, `POSSESSIO_REGISTRY_URL` or `_URL_FILE` | `postgres` | Registry and audit (schema in `deploy/sql`) |
| `POSSESSIO_ENROLL_CA` | `stepca` | Device CA |
| `POSSESSIO_ENROLL_DEVICE_CA_FILE` | required with step-ca | Issuing intermediate first, then the root; also the mTLS trust of the public listener |
| `POSSESSIO_ENROLL_STEPCA_URL`, `_STEPCA_ROOT_FILE`, `_STEPCA_PROVISIONER`, `_STEPCA_PROVISIONER_KEY_FILE` | | step-ca endpoint, its TLS root, and the JWK provisioner reserved to this service |
| `POSSESSIO_ENROLL_APPATTEST_TEAM_ID`, `_APPATTEST_BUNDLE_ID` | off | Turns on App Attest verification |
| `POSSESSIO_ENROLL_ANDROID_KEY` | `false` | Turns on Android Key Attestation verification |
| `POSSESSIO_SSF_CONFIG`, `POSSESSIO_SSF_KEY` | off | Shared Signals to the identity provider (S-0059, `spec/suite/shared-signals.md`): CAEP `session-revoked` when a device is revoked and `credential-change` when one is enrolled, signed with the key referenced in `POSSESSIO_SSF_KEY` (`go/keys`) |

Laboratory only, refused without `POSSESSIO_ENROLL_LAB=true`: `POSSESSIO_ENROLL_CA=lab` (local CA from `go/pki/labca`; `POSSESSIO_ENROLL_LAB_CA_CERT_FILE`/`_KEY_FILE` to reuse one, `POSSESSIO_ENROLL_LAB_CA_OUT` to write its certificate), `POSSESSIO_REGISTRY=memory`, `POSSESSIO_ENROLL_ALLOW_UNATTESTED=true`, `POSSESSIO_ENROLL_APPATTEST_ALLOW_DEVELOPMENT=true`, and an `http://` JWKS URI.

## Limits

Challenges and the DPoP replay cache are in process memory: run one instance. The other pending items are in `spec/suite/enroll.md` §6.
