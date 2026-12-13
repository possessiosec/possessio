# Conceptos

[English](../concepts.md) · [Português (Brasil)](../pt-BR/concepts.md) · **Español** · [简体中文](../zh-Hans/concepts.md)

> Traducción de la versión en inglés. Si difieren, prevalece la [versión en inglés](../concepts.md).

## El problema: un token bearer funciona para quien lo tenga

Un access token de OAuth común es un token bearer. Cualquiera que lo obtenga, de un log, un proxy, una copia de seguridad, un malware en el dispositivo o un intermediario comprometido, puede reutilizarlo desde cualquier máquina hasta que expire. Los refresh tokens alargan esa ventana.

Los tokens restringidos al emisor (sender-constrained) cierran esa brecha. El servidor de autorización registra, dentro del token, qué clave tiene el cliente legítimo. El servidor de recursos rechaza el token salvo que la solicitud también demuestre la posesión de esa clave. Un token robado no sirve en otro dispositivo ni con `curl`.

Possessio implementa las dos formas estandarizadas de hacerlo y permite activar cada una de forma independiente.

## Capa 1: DPoP (RFC 9449)

El dispositivo guarda un par de claves EC P-256, generado en hardware cuando existe (Secure Enclave en plataformas Apple, StrongBox o TEE en Android). La clave privada no se puede exportar.

En **cada solicitud HTTP**, el cliente firma un JWT corto, la *prueba DPoP*, y lo envía en el encabezado `DPoP`:

```text
Header  {"alg":"ES256","jwk":{"crv":"P-256","kty":"EC","x":"…","y":"…"},"typ":"dpop+jwt"}
Claims  {"ath":"…","htm":"GET","htu":"https://api.example.com/v1/accounts","iat":1764220800,"jti":"…","nonce":"…"}
```

| Claim | Significado |
|---|---|
| `jti` | ID único, nuevo en cada envío, incluidos los reintentos |
| `htm` | Método HTTP, en mayúsculas |
| `htu` | URL de destino sin query ni fragmento, normalizada (vea abajo) |
| `iat` | Momento de emisión en segundos, corregido con el reloj del servidor |
| `ath` | `base64url(SHA-256(access token))`, presente cuando se envía un token |
| `nonce` | Último `DPoP-Nonce` que el servidor envió para este origen, si lo hay |

El **thumbprint de la JWK** (`jkt`, [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)) es el `base64url(SHA-256)` del JSON canónico de la clave pública. Cuando el cliente pide un token con una prueba, el servidor de autorización pone `cnf.jkt` en el token. Desde entonces:

- las solicitudes envían `Authorization: DPoP <token>` (no `Bearer`) y una prueba nueva;
- el servidor de recursos verifica la firma de la prueba, que `htm`/`htu` coincidan con la solicitud, que `iat` sea reciente, que el `jti` no se haya visto antes, que `ath` coincida con el token y que el `jkt` de la clave de la prueba sea igual al `cnf.jkt` del token.

DPoP es HTTP puro. Pasa por balanceadores, WAFs y API gateways sin cambios, lo que lo convierte en la capa más barata de desplegar.

### Normalización de `htu`

Cliente y servidor deben calcular el mismo `htu`, o toda solicitud falla. Possessio aplica una sola regla en todas partes (regla `BK-P5` de la especificación): esquema y host en minúsculas, puerto por defecto eliminado (443 para https, 80 para http), ruta exactamente como se envió (sin decodificar, sin unir barras), ruta vacía se convierte en `/`, sin query, sin fragmento.

El servidor debe comparar con la URL **pública** que usó el cliente, no con la URL interna después de que los proxies la reescribieron. Vea [Requisitos del servidor](server-requirements.md#2-servidor-de-recursos-o-gateway).

### Nonces

El servidor puede exigir en la prueba un nonce elegido por él, lo que limita cuánto tiempo sigue siendo útil una prueba calculada de antemano. El servidor responde `401` con `WWW-Authenticate: DPoP error="use_dpop_nonce"` (o `400 {"error":"use_dpop_nonce"}` en el token endpoint) y un encabezado `DPoP-Nonce`. El cliente guarda el nonce por origen (esquema + host + puerto) y reintenta una vez con una prueba nueva. Possessio lo hace automáticamente y actualiza el nonce guardado con cualquier respuesta que traiga `DPoP-Nonce`.

### Corrección del reloj

Los relojes de los dispositivos suelen estar mal. Possessio lee el encabezado `Date` de cada respuesta y mantiene un desfase, de modo que `iat` se calcula en la hora del servidor. Si el servidor rechaza una prueba con `invalid_dpop_proof` y el `Date` movió el desfase al menos el umbral (5 segundos por defecto), el cliente reintenta una vez.

## Capa 2: tokens vinculados al certificado con mTLS (RFC 8705)

El dispositivo guarda un segundo par de claves, también en hardware, y un certificado X.509 de corta duración emitido por su CA de dispositivos. El certificado se presenta como certificado de cliente en el handshake TLS.

La forma recomendada de atar el dispositivo a la sesión está en el servidor: un registro de dispositivos guarda el certificado del dispositivo y los `jkt` DPoP registrados, y el servidor de recursos verifica ambos en cada solicitud (`DeviceBinding.check`). Opcionalmente, cuando el token se emite sobre una conexión con autenticación mutua, el servidor de autorización también puede escribir `cnf.x5t#S256 = base64url(SHA-256(certificado DER))` en el token, y el servidor de recursos lo compara con el certificado visto en el handshake.

mTLS agrega lo que DPoP solo no ofrece: el borde puede rechazar dispositivos desconocidos antes de leer cualquier HTTP, y revocar un certificado corta al dispositivo en la capa TLS. A cambio, necesita mucha más infraestructura: una PKI, un servicio de enrolamiento y un borde que termine y reenvíe los certificados de cliente. Vea [Requisitos del servidor](server-requirements.md).

## Capas independientes, una API

| DPoP | mTLS | En la red | El token lleva |
|---|---|---|---|
| desactivado | desactivado | `Authorization: Bearer` (modo heredado) | nada |
| activado | desactivado | `Authorization: DPoP` + encabezado `DPoP` | `cnf.jkt` |
| desactivado | activado | `Authorization: Bearer` + certificado de cliente | `cnf.x5t#S256` |
| activado | activado | ambas | `cnf.jkt`; opcionalmente también `cnf.x5t#S256`. Vinculación al dispositivo por el registro en el servidor (recomendado) |

**Configuración recomendada:** DPoP obligatorio, vinculación al dispositivo en el registro del servidor por el `jkt` registrado y `cnf.x5t#S256` como capa extra opcional. Vea [Requisitos del servidor](server-requirements.md#patrón-recomendado-dpop-obligatorio-vinculación-al-dispositivo-en-el-servidor).

El mismo objeto cliente recibe una sección opcional de DPoP y una sección opcional de mTLS. Puede entregar DPoP primero y agregar mTLS después sin cambiar las llamadas. Vea [Despliegue](rollout.md).

## Qué prueba cada capa

DPoP prueba la posesión de una clave. No prueba que la app sea legítima, que el usuario esté presente ni que el usuario quisiera esa operación. Cada una de esas preguntas tiene su propio mecanismo:

| Pregunta | Quién responde | Qué no responde |
|---|---|---|
| **Posesión**: ¿la solicitud se hizo con la clave del dispositivo registrado? | La prueba DPoP (y el certificado del dispositivo por mTLS) ligada al token y al registro de dispositivos | Si el dispositivo está en manos de un atacante |
| **Integridad**: ¿es la app verdadera en un dispositivo verdadero? | Atestación de la plataforma en el registro (App Attest, Android Key Attestation y Play Integrity), verificada por el servidor. La clave de atestación no es la clave DPoP | Lo que la app hace después del registro |
| **Presencia**: ¿el usuario está aquí ahora? | Passkey con verificación del usuario (step-up) | Si el usuario leyó lo que aprobó |
| **Intención**: ¿es esta la operación que el usuario aprobó? | Step-up ligado al hash de la operación (método, ruta y campos declarados), calculado por el servidor a partir de la solicitud que va a ejecutar | Campos que quedaron fuera del hash de la operación |

**DPoP no firma el cuerpo.** La prueba cubre método, URL, hora, un identificador único y el hash del token de acceso, no el cuerpo de la solicitud. En las rutas en que el cuerpo lleva la decisión (monto, cuenta de destino, nuevo teléfono), declare esos campos en el hash de la operación para que el step-up los cubra ([passkey-and-dbsc.md](../../spec/passkey-and-dbsc.md), BK-W4, BK-W9). Una firma sobre el mensaje completo (HTTP Message Signatures, RFC 9421, con Content-Digest, RFC 9530) no forma parte de Possessio hoy.

**Una app comprometida es un oráculo de firma.** En un dispositivo con root o jailbreak, o con la app instrumentada, el atacante no copia una clave de hardware, pero puede pedirle que firme. La posesión pasa a probar el dispositivo, no la persona ni la intención. Por eso las operaciones sensibles piden el step-up anterior, y la atestación se verifica en el registro.

## Claves y sus ciclos de vida

| Clave | Se crea | Se destruye | Se guarda |
|---|---|---|---|
| Clave DPoP | Al inicio de cada login | En el logout, o cuando empieza un login nuevo | Secure Enclave, o StrongBox/TEE |
| Clave mTLS | En cada generación de certificado (enrolamiento y cada renovación) | Después de instalar la generación siguiente, en la revocación o al cambiar de usuario | Secure Enclave, o StrongBox/TEE |

Las dos claves nunca se comparten (`BK-K4`). Las claves no exigen autenticación del usuario en cada uso (`BK-K3`): la biometría pertenece al flujo de login de la app, no a cada firma.

Cada clave informa dónde vive realmente con `KeyProtection` (`secureEnclave`/`software` en Apple, `STRONGBOX`/`TRUSTED_ENVIRONMENT`/`SOFTWARE` en Android). Envíelo a la telemetría y decida qué hacer con los dispositivos que solo tienen claves en software.

## Cómo es una solicitud

```mermaid
sequenceDiagram
    participant App
    participant Lib as Possessio
    participant Edge as Borde (TLS)
    participant API as Servidor de recursos
    App->>Lib: data(for: request, accessToken)
    Lib->>Lib: proof = sign(htm, htu, iat, jti, ath, nonce)
    Lib->>Edge: handshake TLS (certificado de cliente, si hay mTLS)
    Lib->>Edge: Authorization: DPoP token, DPoP: proof
    Edge->>API: solicitud + certificado de cliente reenviado
    API->>API: valida la prueba, verifica cnf.jkt y el registro del dispositivo (y cnf.x5t#S256 si está)
    API-->>Lib: 401 use_dpop_nonce + DPoP-Nonce (a veces)
    Lib->>Lib: guarda el nonce, prueba nueva (como máximo un reintento)
    Lib->>Edge: reintento
    API-->>Lib: 200
    Lib-->>App: (data, response)
```

## Lo que la biblioteca garantiza en el cliente

- Cada envío, incluido un reintento, recibe una prueba y un `jti` nuevos (`BK-C1`).
- Como máximo un reintento automático por llamada, solo por `use_dpop_nonce` o corrección de reloj (`BK-C3`).
- La biblioteca nunca reintenta `invalid_token`; renovar los tokens es tarea de la app (`BK-C4`).
- No se siguen redirecciones con DPoP activo, porque la prueba se firmó para la URL original (`BK-C5`).
- Los cuerpos no reenviables (streams, cuerpos one-shot) desactivan el reintento (`BK-C6`).
- Un encabezado `DPoP` definido por el llamador siempre se reemplaza (`BK-C7`).
- La identidad mTLS se lee en cada handshake, así que un certificado renovado se usa después de `resetConnections()` (`BK-M1`).

## Lo que queda en manos de la app y del servidor

- Login, almacenamiento y renovación de tokens. Use refresh single-flight ante `invalid_token`.
- Atestación de la app y del dispositivo (App Attest, Play Integrity, Android Key Attestation). La biblioteca le entrega la cadena de atestación y el CSR; verificarlos es tarea del servidor.
- La PKI de dispositivos y la emisión de certificados.
- Una caché de replay distribuida en producción.

## Glosario

| Término | Significado |
|---|---|
| Prueba (proof) | El `dpop+jwt` firmado que se envía en el encabezado `DPoP` |
| `jkt` | Thumbprint SHA-256 de la JWK de la clave pública DPoP |
| `cnf` | Claim de confirmación del token, que indica la clave o el certificado vinculado |
| `x5t#S256` | Thumbprint SHA-256 del certificado de cliente, en base64url |
| `ath` | Hash del access token, que ata la prueba a un token |
| XFCC | `x-forwarded-client-cert`, encabezado que muchos bordes usan para reenviar el certificado de cliente |
| Generación | Un par de clave mTLS y certificado; la renovación crea una generación nueva |
| Anti-downgrade | Un token vinculado nunca pasa como token bearer simple |
| Enrolamiento | Emisión del primer certificado del dispositivo, después de la atestación |
