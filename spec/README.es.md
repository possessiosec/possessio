# Especificación de Possessio

[English](README.md) · [Português (Brasil)](README.pt-BR.md) · **Español** · [简体中文](README.zh-Hans.md)

> Traducción de la versión en inglés. Si difieren, prevalece la [versión en inglés](README.md).

Reglas que el cliente (Swift, Kotlin) y el servidor (Go, y la biblioteca de la integración JVM) aplican de forma idéntica. Cada regla tiene un vector en
[`vectors/vectors.json`](vectors/vectors.json) cuando es posible. Base: RFC 9449, RFC 8705, RFC 7638, RFC 7515, RFC 2986.

## 1. Clave

- **BK-K1** EC P-256, ES256. Ningún otro algoritmo para las claves de DPoP y mTLS (el módulo DBSC también acepta RS256 para claves del navegador, BK-D6).
- **BK-K2** No exportable y en hardware cuando exista (Secure Enclave; StrongBox, luego TEE). La protección obtenida se expone (`KeyProtection`).
- **BK-K3** Sin autenticación del usuario por cada uso de la clave.
- **BK-K4** Una clave DPoP por sesión de login. Una clave mTLS por generación de certificado. Ninguna reutiliza la otra.

## 2. JWK y thumbprint

- **BK-J1** El `jwk` del header tiene solo `kty`, `crv`, `x`, `y`.
- **BK-J2** `x` e `y` tienen siempre 32 bytes, con ceros a la izquierda (vectores `leadingZeroX`, `leadingZeroY`).
- **BK-J3** `jkt` = base64url(SHA-256(`{"crv":"P-256","kty":"EC","x":"…","y":"…"}`)), RFC 7638 (vectores `thumbprints`, `rfc7638`).

## 3. Prueba

- **BK-P1** Header `typ` = `dpop+jwt`, `alg` = `ES256`.
- **BK-P2** Claims: `jti` (UUID v4 nuevo por envío), `htm` (mayúsculas), `htu`, `iat` (segundos, reloj corregido), `ath` cuando hay access token, `nonce` cuando el servidor lo envió.
- **BK-P3** Firma JOSE R ‖ S de 64 bytes; DER convertido (vectores `der`).
- **BK-P4** `ath` = base64url(SHA-256(token en ASCII)) (vectores `ath`).
- **BK-P5** `htu`: esquema y host en minúsculas; puerto por defecto omitido (443/80); un puerto con cero a la izquierda (`:0443`, `:08443`) o fuera de 1–65535 se rechaza, nunca se normaliza; ruta tal como se envió, sin decodificar ni normalizar barras; ruta vacía se convierte en `/`; sin query ni fragmento; un host que termina en punto (`api.example.com.`) se rechaza, nunca se normaliza (vectores `htu` y `htuInvalid`).

## 4. Cliente HTTP

- **BK-C1** Cada envío, incluido un reintento, lleva una prueba nueva.
- **BK-C2** Nonce guardado por origen (esquema + host + puerto), actualizado por cualquier respuesta con `DPoP-Nonce`.
- **BK-C3** Como máximo un reintento por llamada: `use_dpop_nonce` (401 con `WWW-Authenticate: DPoP error=…` o 400 con cuerpo JSON), o `invalid_dpop_proof` cuando el `Date` de la respuesta movió el reloj más allá del umbral (por defecto 5 s).
- **BK-C4** La biblioteca no reintenta `invalid_token` ni otros errores.
- **BK-C5** Con DPoP activo, no se siguen redirecciones.
- **BK-C6** Un cuerpo no reenviable (stream, one-shot) desactiva el reintento.
- **BK-C7** `Authorization: DPoP <token>` con DPoP; `Bearer` sin él. Un encabezado `DPoP` del llamador siempre se reemplaza.
- **BK-C8** Pinning SPKI por host con al menos 2 pins (clave actual y una de respaldo offline). Un fallo se convierte en un error tipado con el host (`PossessioError.pinning`, `PinningFailureException`), distinto de un error de red.
- **BK-C9** El desfase del reloj del servidor está expuesto. Un fallo de TLS causado por las fechas del certificado se convierte en un error tipado de reloj del dispositivo (`deviceClockSuspect`, `DeviceClockException`); la app no borra la identidad ni pide login por ello. La clasificación es explícita, comparando las fechas de la cadena con el reloj del dispositivo, y tiene prioridad sobre "certificado no confiable": con pinning propio, iOS solo devuelve `-999 cancelled` y Android solo "trust anchor not found".

## 5. mTLS

- **BK-M1** La identidad se lee en cada handshake; cambiar la identidad y llamar a `resetConnections` hace que la siguiente conexión use el certificado nuevo.
- **BK-M2** Sin identidad, el handshake continúa sin certificado; un servidor que exige mTLS lo rechaza.
- **BK-M3** `x5t#S256` = base64url(SHA-256(certificado DER)); a partir de un hash hexadecimal (XFCC) es la misma conversión (vector `certificate`).
- **BK-M4** CSR PKCS#10 con subject vacío (o solo CN), SPKI P-256, atributos vacíos y `ecdsa-with-SHA256`; aceptado por `openssl req -verify`.
- **BK-M5** Renovación del certificado: solo a partir de `renewAfter`; backoff exponencial con tope y jitter entre fallos; se respeta `Retry-After` de 429/503; nunca se espera más allá de `notAfter`; un certificado vencido requiere un nuevo enrolamiento.

## 6. Validación en el servidor

En orden, con el motivo de rechazo entre paréntesis:

1. exactamente un encabezado DPoP, hasta 8 KiB (`MISSING`, `MULTIPLE`, `MALFORMED`);
2. JWT con tres partes base64url, header y payload en JSON estricto (sin miembros duplicados, escapes `\u` con exactamente cuatro dígitos hex), sin `crit` (`MALFORMED`);
3. `typ` y `alg` (`TYP`, `ALG`);
4. `jwk` pública P-256, sin `d`, 32 bytes en base64url canónico (sin relleno, bits finales en cero), punto en la curva (`JWK`); firma (`SIGNATURE`);
5. `htm` y `htu`, comparando ambas URLs normalizadas por BK-P5 (`HTM`, `HTU`);
6. `iat` entero dentro de [ahora − edad máxima, ahora + tolerancia] (`IAT`);
7. `nonce` válido cuando se exige, o cuando está presente con verificador (`NONCE`, responde `use_dpop_nonce`);
8. `jti` de 8 a 128 caracteres (`MALFORMED`);
9. `ath` igual al token recibido (`ATH`) y `jkt` igual a `cnf.jkt` (`JKT_MISMATCH`), antes de registrar el `jti`;
10. `jti` no visto antes para este `jkt` dentro de la ventana (`JTI`).

- **BK-S1** Anti-downgrade: `cnf.jkt` exige el esquema DPoP y una prueba de la misma clave; `cnf.x5t#S256` exige el mismo certificado. Vale en todas las fases del despliegue.
- **BK-S2** Respuestas: 401 `WWW-Authenticate: DPoP error="invalid_dpop_proof"|"use_dpop_nonce"|"invalid_token", algs="ES384 ES256"`; 400 `{"error":"…"}` en el token endpoint.
- **BK-S3** El `htu` esperado es la URL pública, reconstruida por configuración o con los encabezados del borde de confianza.
- **BK-S4** Los logs llevan el `jkt` y el motivo; nunca la prueba ni el token.
- **BK-S5** Vinculación al dispositivo en el servidor (patrón recomendado): con DPoP obligatorio, el `jkt` de la prueba debe estar registrado para un dispositivo activo del mismo `sub`; un certificado presentado debe ser el registrado. `cnf.x5t#S256` en el token es una capa extra opcional y, cuando está presente, sigue bajo BK-S1.
- **BK-S6** Nonce sin estado `<kid>.<ventana>.<HMAC>`; la clave actual emite y las anteriores todavía validan, para que la rotación no rompa a quien tiene un nonce en la mano.
- **BK-S7** Access token verificado contra un JWKS con varias claves; un `kid` desconocido dispara una nueva búsqueda con límite de frecuencia; una búsqueda fallida conserva las claves conocidas; nunca se acepta nada sin clave.
- **BK-S8** Toda implementación de servidor pasa los casos de [`contract/`](contract/README.es.md) con los mismos motivos de rechazo.
