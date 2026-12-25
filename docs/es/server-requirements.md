# Requisitos del servidor

[English](../server-requirements.md) · [Português (Brasil)](../pt-BR/server-requirements.md) · **Español** · [简体中文](../zh-Hans/server-requirements.md)

> Traducción de la versión en inglés. Si difieren, prevalece la [versión en inglés](../server-requirements.md).

Dentro de la app, Possessio es autosuficiente: crea y guarda las claves, arma las pruebas, maneja nonces y reloj y realiza el handshake mTLS. Lo que no puede hacer es decidir si un token está vinculado, emitir certificados ni verificarlos en el borde. Esta página enumera lo que su backend debe ofrecer.

| Componente | Solo DPoP | DPoP + mTLS |
|---|---|---|
| [1. Servidor de autorización (IdP)](#1-servidor-de-autorización-idp) | Obligatorio | Obligatorio |
| [2. Servidor de recursos o gateway](#2-servidor-de-recursos-o-gateway) | Obligatorio | Obligatorio |
| [3. PKI de dispositivos](#3-pki-de-dispositivos) | | Obligatorio |
| [4. Servicio de enrolamiento](#4-servicio-de-enrolamiento) | | Obligatorio |
| [5. Borde y terminación TLS](#5-borde-y-terminación-tls) | Reenviar encabezados | Obligatorio |

## 1. Servidor de autorización (IdP)

### Para DPoP

- **Soporta la RFC 9449 en el token endpoint**: acepta un encabezado `DPoP` en `authorization_code`, `refresh_token` y cualquier otro grant que usen sus apps, valida la prueba (mismas reglas que en el [§2](#2-servidor-de-recursos-o-gateway)) y devuelve `token_type: DPoP`.
- **Vincula el access token**: `cnf.jkt` en los access tokens JWT, o en la respuesta de introspección para tokens opacos.
- **Vincula el refresh token** de los clientes públicos (las apps móviles son clientes públicos). La RFC 9449 §5 lo exige: un refresh debe llevar una prueba de la misma clave. Sin esto, un refresh token robado emite tokens nuevos para la clave del atacante.
- **Vincula el authorization code** cuando sea posible, con `dpop_jkt` en la solicitud de autorización o de PAR. La app obtiene el valor con `publicJWK.thumbprint` (Swift) o `publicJwk.thumbprint()` (Kotlin).
- **Responde los errores en el formato que el cliente entiende**: `400 {"error":"invalid_dpop_proof"}` o `{"error":"use_dpop_nonce"}` con un encabezado `DPoP-Nonce`.
- **Puede exigir DPoP por cliente**, para que un cliente registrado como DPoP no pueda obtener tokens sin vinculación. Sin esto, la regla anti-downgrade del servidor de recursos es la única barrera.
- Envía un encabezado `Date` (casi todos los servidores lo hacen). Los clientes lo usan para corregir su reloj.

### Para mTLS

- **Soporta opcionalmente los tokens vinculados al certificado de la RFC 8705** (`tls_client_certificate_bound_access_tokens`), escribiendo `cnf.x5t#S256` a partir del certificado de cliente de la solicitud de token. No es necesario en el patrón recomendado de abajo, donde la vinculación al dispositivo vive en el registro del servidor.
- **Conoce el certificado de cliente aunque no termine el TLS.** En la mayoría de los despliegues el borde termina el TLS, así que el IdP debe leer el certificado de un encabezado definido por el borde de confianza, y solo de él. Verifique los formatos de encabezado que acepta su IdP (XFCC, PEM, PEM con codificación URL, DER en base64) y configure el borde para que coincida.
- **Acepta el certificado del dispositivo para autenticar al cliente o solo para la vinculación.** Las apps móviles suelen mantener `none` (PKCE) como autenticación de cliente y usar el certificado solo para la vinculación; verifique que su IdP permita esa combinación.

### Patrón recomendado: DPoP obligatorio, vinculación al dispositivo en el servidor

La configuración recomendada es:

- **DPoP obligatorio** para los clientes de la app: todo token lleva `cnf.jkt`, y el anti-downgrade (`BK-S1`) vale en todas las fases;
- **vinculación al dispositivo en el servidor**: un registro de dispositivos (id del dispositivo, usuario, `jkt` DPoP registrados y el certificado cuando el dispositivo usa mTLS) escrito solo por el servicio de enrolamiento. El gateway o la API verifica que el `jkt` de la prueba esté registrado para un dispositivo activo del `sub` del token (`DeviceBinding.check` en `possessio-server`, `BK-S5`), con una caché corta invalidada en la revocación y rechazo cuando el registro no está disponible;
- **`cnf.x5t#S256` en el token es opcional**, una capa extra. Agréguelo cuando su IdP pueda escribir `cnf.jkt` y `cnf.x5t#S256` en el mismo token. El anti-downgrade sigue aplicándose: una vez que un token lleva `cnf.x5t#S256`, nunca pasa sin el certificado correspondiente.

Este patrón funciona con cualquier IdP que soporte la RFC 9449, mantiene la revocación inmediata (el registro se verifica en cada solicitud) y no depende del soporte a la RFC 8705 ni de cómo el IdP lee el certificado de cliente detrás del borde. Lo que no ofrece es un token atado, dentro de sí mismo, a un certificado específico; con mTLS activo, `DeviceBinding.check` sigue exigiendo que el certificado presentado sea el registrado. Deje constancia de la decisión: forma parte de su modelo de amenazas.

## 2. Servidor de recursos o gateway

La validación puede vivir en cada API, en un plugin de API gateway o en un sidecar. `possessio-server` la cubre en el gate (Go) y en la biblioteca de la integración JVM; otras plataformas deben implementar las mismas reglas ([`spec/README.es.md` §6](../../spec/README.es.md#6-validación-en-el-servidor)) y probarlas con los vectores compartidos.

Requisitos:

1. **Validar la prueba** en toda solicitud que use el esquema `DPoP` o lleve un token vinculado a DPoP: firma, `typ`, `alg`, `htm`, `htu`, `iat`, `jti`, `ath`, `jkt`.
2. **Aplicar el anti-downgrade** en todas las fases del despliegue (`BK-S1`): un token con `cnf.jkt` nunca pasa como `Bearer`, y un token con `cnf.x5t#S256` nunca pasa sin el certificado correspondiente.
   Con el patrón recomendado, **verificar también el registro de dispositivos** en cada solicitud (`BK-S5`): el `jkt` de la prueba registrado para un dispositivo activo del `sub` del token y, cuando llega un certificado de cliente, que sea el registrado.
3. **Usar el `htu` público** (`BK-S3`). Los proxies reescriben host, puerto y ruta. Reconstruya la URL que usó el cliente a partir de la configuración (la URL base pública de la ruta) o de encabezados de reenvío que solo su borde puede definir. Nunca confíe en un `Host` enviado por el cliente para esto.
4. **Compartir la caché de replay** entre todos los nodos que atienden la misma audiencia. La operación `firstSeen` debe ser atómica. Decida y documente el comportamiento cuando no esté disponible; prefiera rechazar.
5. **Compartir las claves de nonce** entre los nodos si usa `StatelessNonceService`, y rotarlas con solapamiento (`BK-S6`): el nonce lleva el id de la clave, así que despliegue `[nueva, antigua]`, espere dos ventanas y luego retire la antigua.
6. **Responder con los errores correctos** (`BK-S2`): `401` + `WWW-Authenticate: DPoP error="invalid_dpop_proof"|"use_dpop_nonce"|"invalid_token", algs="ES384 ES256"`. Agregue `DPoP-Nonce` al pedir un nonce.
7. **Registrar con seguridad** (`BK-S4`): motivo del rechazo y `jkt`, nunca la prueba, el token ni el certificado.
8. **No redirigir** endpoints protegidos con DPoP. Los clientes no siguen redirecciones con DPoP activo.
9. **Sincronizar los relojes** (NTP) en todos los nodos que validan. Las ventanas de `iat` son de segundos.
10. **Verificar los access tokens contra el JWKS del IdP con varias claves** (`BK-S7`): un `kid` desconocido dispara una nueva búsqueda con límite de frecuencia, nunca un rechazo inmediato y nunca una aceptación sin clave. `possessio-server` lo hace con su resolvedor de JWKS.
11. **Pasar la suite de contrato** (`BK-S8`): cualquier implementación, incluido un plugin de gateway que envuelva Possessio, ejecuta [`spec/contract/`](../../spec/contract/README.es.md) y obtiene los mismos resultados.

## 3. PKI de dispositivos

Una CA dedicada que emite un certificado por clave de dispositivo. No use una CA de confianza pública ni reutilice la CA de sus servidores.

| Tema | Recomendación |
|---|---|
| Jerarquía | Raíz offline, intermedia emisora online. El borde confía solo en la intermedia (o en la raíz, con name constraints) |
| Tipo de clave | EC P-256, igual que las claves de los dispositivos |
| Validez | Corta: de días a pocas semanas. Una validez corta reduce la dependencia de la revocación |
| Perfil | `keyUsage = digitalSignature`, `extendedKeyUsage = clientAuth`, sin el indicador `CA`. Un SAN URI con un identificador opaco del dispositivo (por ejemplo `urn:example:device:<id>`) es práctico para logs y registros |
| Subject | Vacío o un CN seudónimo. Nunca datos personales |
| Revocación | CRL u OCSP que su borde realmente pueda consumir. Pruebe el formato exacto: algunos bordes rechazan CRLs con extensiones que no soportan, lo que puede hacer fallar todos los handshakes |
| Emisión | Solo a través del servicio de enrolamiento, nunca por llamadas directas de los dispositivos |
| Auditoría | Registre cada emisión, renovación y revocación con dispositivo, usuario y resultado de la atestación |

La biblioteca genera un CSR con subject vacío (o solo CN), SPKI P-256, atributos vacíos y `ecdsa-with-SHA256` (`BK-M4`), o SPKI P-384 con `ecdsa-with-SHA384` (`BK-CA07`). La CA debe aceptar ese perfil y definir todas las extensiones por su cuenta.

## 4. Servicio de enrolamiento

Un endpoint autenticado que convierte un CSR en un certificado después de demostrar que la clave está en un dispositivo genuino que ejecuta su app genuina.

### Enrolamiento

1. El usuario inició sesión. La propia llamada de enrolamiento está protegida con DPoP.
2. El servidor emite un **desafío** de un solo uso atado a la sesión.
3. La app crea la clave mTLS (con el desafío en la Android Key Attestation), arma el CSR y reúne la atestación:
   - **iOS**: una aserción de App Attest sobre el hash del CSR y el desafío.
   - **Android**: la cadena de la Key Attestation de `attestationChain(alias)` y un token de Play Integrity.
4. El servidor verifica:
   - la autofirma del CSR y que la clave sea P-256 con SHA-256 o P-384 con SHA-384, nunca mezclados;
   - la atestación: app y dispositivo genuinos, desafío correcto y (Android) clave atestada igual a la del CSR, con el nivel de seguridad esperado;
   - límites de frecuencia por usuario y por dispositivo.
5. El servidor registra el dispositivo (thumbprint del certificado, `jkt` DPoP si corresponde, usuario, resultado de la atestación, nivel de protección de la clave) y devuelve la cadena del certificado sin la raíz.

### Renovación

- La app renueva antes del vencimiento (por ejemplo a dos tercios de la validez) con una **clave nueva y un CSR nuevo**: una generación nueva, nunca una nueva firma de la clave antigua.
- La solicitud de renovación se autentica con el certificado actual (por mTLS) y el token DPoP.
- Después del éxito, la app llama a `resetConnections` y renueva su token.

### Revocación

- Revoque en el logout de todos los dispositivos, la recuperación de cuenta, la pérdida del dispositivo, un fallo de atestación y la reinstalación.
- Publique en la CRL/OCSP y actualice el registro de dispositivos. Con certificados de corta duración, rechazar la renovación suele ser la revocación efectiva más rápida.

### Recuperación cuando un intruso se enroló primero

Con la autenticación reforzada desactivada en el primer enrolamiento (`POSSESSIO_ENROLL_FIRST_DEVICE_STEP_UP=false`; está activada por defecto), quien tiene la contraseña puede enrolar un dispositivo antes que el usuario. Con ella activada necesita además el segundo factor. En ambos casos, el usuario queda rechazado con el cliente antiguo, sin vínculo, en todas las rutas y en todos los modos, y revocar el dispositivo hostil no lo cambia: un dispositivo revocado sigue contando como enrolado. Recupere en este orden:

1. En el proveedor de identidad: cambie la credencial y revoque las sesiones y los tokens de la cuenta. Esto es lo que detiene al intruso en las rutas que solo exigen un token vinculado; allí el gate no consulta el dispositivo.
2. Revoque el dispositivo hostil (`devices.sh revoke ID` en el servidor, o `POST /v1/operator/devices/{id}/revoke`). Esto lo detiene en las rutas que exigen dispositivo.
3. El usuario vuelve a entrar con autenticación reforzada y enrola su propio dispositivo. Sin ella, nadie enrola otro dispositivo en esa cuenta.

La secuencia se ejercita en `TestRecoveryAfterHostileFirstEnrollment` (`go/gate/recovery_hostile_test.go`), con el servicio de inscripción, el registro de dispositivos y el gate reales.
## 5. Borde y terminación TLS

### Para DPoP

DPoP viaja en encabezados HTTP. El borde debe:

- reenviar `DPoP`, `Authorization`, `DPoP-Nonce`, `WWW-Authenticate` y `Date` sin cambios;
- no eliminar ni unir encabezados `DPoP` repetidos;
- definir encabezados de reenvío confiables (`X-Forwarded-Proto`, `X-Forwarded-Host` o `Forwarded`) y sobrescribir cualquier valor enviado por el cliente, para que el validador pueda reconstruir el `htu` público;
- no reescribir la ruta de una forma que el validador no pueda revertir.

### Para mTLS

- **Exigir certificados de cliente** en el hostname mTLS y validar la cadena solo contra la CA de dispositivos, con revocación.
- **Usar un hostname separado** para mTLS (por ejemplo `mtls-api.example.com`). Un certificado de cliente opcional en un hostname compartido hace que versiones antiguas de la app y navegadores fallen de forma impredecible, y la reanudación de sesión TLS puede llevar la identidad equivocada.
- **Reenviar el certificado** al siguiente salto en un encabezado (XFCC con `Hash` y/o `Cert`, o un encabezado propio). El IdP y el servidor de recursos deben recibirlo.
- **Borrar cualquier copia entrante** de ese encabezado en toda solicitud que venga de fuera. Un encabezado de certificado reenviado que el cliente pueda definir es un bypass completo.
- **Hacer que el origen solo sea accesible a través del borde**: mTLS entre borde y origen, o una allowlist de red estricta. Si una capa intermedia (WAF, application gateway, API manager) puede alcanzarse directamente, también debe rechazar encabezados falsificados.
- **Preservar el encabezado a través de cada capa intermedia.** Pruébelo salto a salto: algunos gateways descartan encabezados desconocidos o limitan su tamaño, y un certificado PEM completo ocupa alrededor de 1 KB.

## Lista de verificación

- [ ] El IdP emite `token_type: DPoP` con `cnf.jkt` y vincula los refresh tokens.
- [ ] El IdP puede exigir DPoP por cliente.
- [ ] Registro de dispositivos verificado en cada solicitud (`DeviceBinding.check`), caché invalidada en la revocación, rechazo cuando no está disponible.
- [ ] (opcional, mTLS) El IdP escribe `cnf.x5t#S256` a partir de un encabezado que solo el borde puede definir.
- [ ] Los validadores aplican el anti-downgrade en todas las fases.
- [ ] El `htu` se reconstruye a partir de valores confiables del borde.
- [ ] Caché de replay compartida y atómica; modo de fallo decidido.
- [ ] Relojes sincronizados.
- [ ] (mTLS) CA de dispositivos, validez corta, CRL/OCSP funcionando en el borde.
- [ ] (mTLS) El enrolamiento verifica la atestación y registra el dispositivo.
- [ ] (mTLS) Hostname separado; el borde elimina los encabezados de certificado entrantes; el origen solo es accesible a través del borde.

Siguiente: [Despliegue](rollout.md).
