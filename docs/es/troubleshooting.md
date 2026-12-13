# Solución de problemas

[English](../troubleshooting.md) · [Português (Brasil)](../pt-BR/troubleshooting.md) · **Español** · [简体中文](../zh-Hans/troubleshooting.md)

> Traducción de la versión en inglés. Si difieren, prevalece la [versión en inglés](../troubleshooting.md).

Empiece por el motivo de rechazo que registró el servidor (`DPoPValidationException.reason()` o `TokenBindingException.reason()`).

## Rechazos de DPoP

| Motivo | Causa habitual | Solución |
|---|---|---|
| `MISSING` | Ningún encabezado `DPoP` llegó al validador. Un proxy lo descartó, o la app usó un cliente sin Possessio | Verifique que cada salto reenvía `DPoP`; use el cliente de Possessio en las llamadas protegidas |
| `MULTIPLE` | Dos encabezados `DPoP`, o uno con coma. A menudo un proxy que unió encabezados, o código de la app que también define `DPoP` | No defina `DPoP` usted mismo; revise la unión de encabezados en el proxy |
| `MALFORMED` | Encabezado truncado (límite de tamaño en un proxy), base64url inválido, `jti` de longitud incorrecta | Aumente los límites de encabezado; busque recodificaciones de intermediarios |
| `TYP`, `ALG`, `JWK` | Prueba no producida por Possessio, o alterada | Revise el cliente; no hay nada que ajustar |
| `SIGNATURE` | Prueba alterada, o un firmante ajeno a Possessio que devuelve DER en lugar de R ‖ S | Use `ECDSASignature.raw(fromDER:)` / `EcdsaSignatures.derToJose` en firmantes propios |
| `HTM` | Método cambiado por un intermediario (por ejemplo, method override) | No reescriba métodos en rutas con DPoP |
| `HTU` | El servidor comparó con la URL interna, el host o el puerto difieren, o la ruta se reescribió o decodificó | Construya el valor esperado con `PublicHtu.from` a partir de los encabezados del borde de confianza; compare el valor esperado registrado con el claim de una prueba de test decodificada |
| `IAT` | Reloj del servidor desfasado, o prueba más antigua que `maxAge` (a menudo una cola de reintentos lenta) | NTP en los servidores; el cliente corrige su propio reloj con `Date` |
| `NONCE` | Nonce exigido y ausente, vencido o de otro nodo con otro secreto | Mismo secreto de nonce en todos los nodos; envíe `DPoP-Nonce` en las respuestas |
| `JTI` | Un replay real, o una capa de reintentos fuera de Possessio que reenvía la misma solicitud | No reenvíe solicitudes DPoP desde proxies o service meshes; los reintentos deben volver a pasar por la biblioteca |
| `ATH` | El token de `Authorization` difiere de aquel para el que se hizo la prueba, o la app envió `Bearer` (Kotlin: `ath` solo se calcula a partir de `Authorization: DPoP`) | Envíe `Authorization: DPoP <token>` |
| `JKT_MISMATCH` | Token vinculado a una clave anterior (un login nuevo creó una clave nueva, pero se sigue usando el token antiguo) | Borre los tokens al crear una clave DPoP nueva |

## Rechazos de vinculación

| Motivo | Causa habitual | Solución |
|---|---|---|
| `DOWNGRADE` | Token vinculado a DPoP enviado como `Bearer` | El cliente debe usar el esquema `DPoP`; revise los feature flags |
| `MISSING_PROOF` | `cnf.jkt` presente, pero no se pasó ninguna prueba validada a `check` | Valide la prueba antes de llamar a `TokenBinding.check` |
| `MISSING_CERTIFICATE` | El token tiene `cnf.x5t#S256` pero la solicitud llegó sin certificado reenviado | Llame al hostname mTLS; verifique que el borde reenvía el encabezado hasta este salto |
| `CERTIFICATE_MISMATCH` | Token emitido con la generación anterior del certificado | Renueve el token después de la renovación y de `resetConnections` |

## Síntomas en el cliente

| Síntoma | Causa | Solución |
|---|---|---|
| La primera llamada después del arranque hace dos viajes de ida y vuelta | El servidor exige nonces; la primera llamada no tiene | Esperado. Los nonces se guardan por origen durante la vida del cliente; reutilice el cliente |
| Las llamadas fallan después de renovar el certificado | Conexiones del pool o sesiones TLS reanudadas todavía usan el certificado antiguo | Llame a `resetConnections()` (Swift) o `resetConnections(client)` (OkHttp) |
| El handshake falla en algunos Android con mTLS | StrongBox rechaza la firma `DIGEST_NONE` durante TLS | `createMtlsKey(..., preferStrongBox = false)` |
| `KeyLostException` después de una restauración o actualización del sistema | Entrada del Keystore inutilizable | Borre los tokens y vaya al login; nunca reintente en bucle |
| `load()` lanza un error en iOS después de una restauración | Blob del Secure Enclave de otro dispositivo | Igual: trátelo como clave perdida |
| `secureEnclaveUnavailable` en las pruebas | El Simulador no tiene Secure Enclave | No pase `requireSecureEnclave: true` en el Simulador; pruebe los caminos de hardware en dispositivos |
| Las redirecciones dejan de funcionar | Las redirecciones están desactivadas con DPoP | Llame directamente a la URL final |

## Colisiones de nombres

Possessio mantiene nombres cortos (`DPoP`, `PinSet`, `ServerClock`, `X509`…) y usa el módulo y el paquete como espacio de nombres, como recomiendan las guías de API de Swift y Kotlin. Ningún tipo público de Swift se llama `Possessio`, así que `Possessio.<Tipo>` siempre resuelve a la biblioteca.

| Síntoma | Causa | Solución |
|---|---|---|
| `'X' is ambiguous for type lookup` en Swift | Su app u otro módulo tiene un tipo con el mismo nombre | Califíquelo (`Possessio.PinSet`) o importe solo lo que usa (`import struct Possessio.PinSet`, `import enum Possessio.CertificateDateClassifier`) |
| `Possessio.<Tipo>` resuelve a su propio código | El target (módulo) de su app también se llama `Possessio` | Cambie el nombre del target de la app (por ejemplo `PossessioDemo`); un módulo con el mismo nombre que una biblioteca importada no se puede desambiguar |
| Colisión con su propio `Possessio`, `PinSet` o `RetryAfter` en Kotlin | Mismo nombre simple en otro paquete | Importe con alias: `import dev.possessio.okhttp.Possessio as PossessioOkHttp` |
| `Module was compiled with an incompatible version of Kotlin` o AGP rechaza los metadatos | Kotlin/AGP antiguos en la app | Possessio publica metadatos Kotlin 2.2 (`languageVersion`/`apiVersion` 2.2, stdlib 2.2.0); use Kotlin 2.1+ / AGP 9.x. No use `-Xskip-metadata-version-check` |
