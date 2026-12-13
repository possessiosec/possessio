# SDS files for `envoy.yaml`

**English** · Envoy reads each certificate from its own file and reloads it when the file changes (rotation
without restart, BK-E49). Each file holds one secret:

```yaml
# /etc/envoy/sds/edge-cert.yaml
resources:
- "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret
  name: edge_cert
  tls_certificate:
    certificate_chain: { filename: /etc/envoy/tls/edge.crt }
    private_key: { filename: /etc/envoy/tls/edge.key }
```

```yaml
# /etc/envoy/sds/device-ca.yaml
resources:
- "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret
  name: device_ca
  validation_context:
    trusted_ca: { filename: /etc/envoy/tls/device-ca.crt }
    crl: { filename: /etc/envoy/tls/device-ca.crl }   # CRL without the IDP extension
```

`device-ca.yaml` holds only the device CA (never the system bundle) and must not set `max_verify_depth` or
`trust_chain_verification`: Envoy merges the SDS secret over `default_validation_context` in `envoy.yaml`, so a value
here would replace the depth limit of 2 (BK-EX20).

`hop-cert.yaml` and `internal-ca.yaml` follow the same shape for the Envoy-to-gate hop. Replace the files
atomically (write then rename), so Envoy never reads a half-written file.
