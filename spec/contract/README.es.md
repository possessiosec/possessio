# Contrato del validador

[English](README.md) · [Português (Brasil)](README.pt-BR.md) · **Español** · [简体中文](README.zh-Hans.md)

> Traducción de la versión en inglés. Si difieren, prevalece la [versión en inglés](README.md).

`validator-cases.json` fija el comportamiento esperado de cualquier implementación del lado servidor:
el validador de pruebas DPoP (§6 de [`../README.es.md`](../README.es.md)), la regla anti-downgrade (BK-S1) y
la vinculación al dispositivo (BK-S5). Una implementación es conforme cuando pasa todos los casos, con
el mismo motivo de rechazo.

Las pruebas las firma `tools/contract/generate.ts` (WebCrypto), con el reloj fijado en
`config.now`. Regenere con `bun tools/contract/generate.ts`; nunca edite el JSON a mano.

## Tipos de caso

| `kind` | Entrada | Resultado aceptado (`value`) |
|---|---|---|
| `validator` | `config` (`now`, `maxAge`, `skew`, `requireNonce`, `nonces` válidos) y `steps[].request` (`dpop` = todos los valores del encabezado, `method`, `htu` público, `accessToken`, `expectedJkt`) | `jkt` |
| `binding` | `input` (`cnf`, `scheme`, `proofJkt`, `presentedX5t`) | `BEARER`, `DPOP`, `MTLS` o `DPOP_AND_MTLS` |
| `device` | `input` (`device` o `null`, `subject`, `proofJkt`, `presentedX5t`) | `deviceId` |

Los pasos de un caso `validator` comparten el mismo validador (la misma caché de replay); cada caso
empieza con estado limpio. Los rechazos usan los nombres de motivo de la especificación: `MISSING`, `MULTIPLE`, `MALFORMED`,
`TYP`, `ALG`, `JWK`, `SIGNATURE`, `HTM`, `HTU`, `IAT`, `NONCE`, `JTI`, `ATH`, `JKT_MISMATCH`;
`DOWNGRADE`, `MISSING_PROOF`, `MISSING_CERTIFICATE`, `CERTIFICATE_MISMATCH`; `UNKNOWN_DEVICE`, `REVOKED`,
`USER_MISMATCH`, `KEY_NOT_REGISTERED`.

## Cómo ejecutarlo

**JVM** (por ejemplo, un plugin de gateway en la JVM): implemente `dev.possessio.server.contract.Adapter`
sobre su código y llame a `ContractSuite.run(json, adapter)`; `report.failures()` debe quedar vacío.
`PossessioAdapter` es la referencia.

**Cualquier lenguaje**: escriba un adaptador de línea de comandos que lea un caso JSON por línea en
stdin y responda una línea por caso en stdout:

```json
{"id":"replay","outcomes":[{"ok":true,"value":"<jkt>","reason":null},{"ok":false,"value":null,"reason":"JTI"}]}
```

y ejecute el runner neutral:

```bash
bun tools/contract/run.ts -- <comando del adaptador>
# referencia, el propio Possessio:
bun tools/contract/run.ts -- java -cp java/server/build/libs/possessio-server.jar dev.possessio.server.contract.ContractAdapterMain
# solo un tipo de caso:
CONTRACT_KINDS=validator bun tools/contract/run.ts -- <comando>
```

El runner sale con 0 cuando todo coincide, 1 cuando hay diferencias (listadas caso por caso) y 2 cuando
el adaptador falla.
