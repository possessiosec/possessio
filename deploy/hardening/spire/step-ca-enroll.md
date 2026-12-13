<!-- Copyright 2026 Under Protection · SPDX-License-Identifier: AGPL-3.0-only -->
# enroll ↔ pki (step-ca) em mTLS

O possessio-enroll pede certificados de aparelho ao step-ca (`StepCaIssuer`, BK-A*). O salto é mTLS (BK-H50):

1. O step-ca serve TLS com certificado da CA de infraestrutura (ou SVID `spiffe://example.org/ns/possessio/sa/possessio-pki`).
2. O enroll autentica com o próprio SVID (`.../sa/possessio-enroll`) num provisioner **X5C** cuja raiz é o bundle do
   SPIRE (ou `ca.crt` de `mtls/lab-ca.sh`), em vez de senha de provisioner JWK:

```json
{ "type": "X5C", "name": "possessio-enroll", "roots": "<PEM do bundle SPIRE>",
  "claims": { "maxTLSCertDuration": "720h", "defaultTLSCertDuration": "720h" },
  "options": { "x509": { "templateFile": "templates/device.tpl" } } }
```

3. A NetworkPolicy `possessio-pki` só aceita o enroll na porta 9000; a chave da CA dos aparelhos fica no KMS do
   step-ca (`kms: awskms:...` em `ca.json`), BK-H40.

Estado: configuração de referência, não exercitada nos testes (o enroll ainda é biblioteca, sem processo próprio).
