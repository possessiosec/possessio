# Seguridad y modelo de amenazas

[English](../security.md) · [Português (Brasil)](../pt-BR/security.md) · **Español** · [简体中文](../zh-Hans/security.md)

> Traducción de la versión en inglés. Si difieren, prevalece la [versión en inglés](../security.md).

Esta página describe qué protege Possessio, contra quién y dónde terminan sus garantías. Para reportar una vulnerabilidad, siga [SECURITY.es.md](../../SECURITY.es.md). No abra un issue público.

> La 0.1.0 es un prelanzamiento y todavía no tuvo una auditoría de seguridad externa.

## Activos

| Activo | Dónde está |
|---|---|
| Clave privada DPoP | Secure Enclave, o StrongBox/TEE; software cuando no hay hardware |
| Clave privada y certificado mTLS | Igual, más el certificado en el Keychain o en el almacenamiento de la app |
| Access y refresh tokens | Almacenamiento de la app (fuera de la biblioteca) |
| Pruebas | Se arman por solicitud, nunca se guardan |
| Caché de replay, secreto del nonce | En el servidor |
| Encabezado del certificado reenviado | Entre el borde y el origen |

## Límites de confianza

```mermaid
flowchart LR
    subgraph Dispositivo
        App --> Lib[Possessio]
        Lib --> HW[(Secure Enclave / Keystore)]
    end
    Lib -- "TLS (+ cert. de cliente)" --> Edge[Borde]
    Edge -- "encabezado del certificado" --> GW[Gateway / API]
    Edge -- "encabezado del certificado" --> IdP
    GW --> RC[(Caché de replay)]
```

1. **Límite del hardware**: las claves privadas nunca lo cruzan. La firma ocurre adentro.
2. **Del dispositivo al borde**: la internet pública. Todo aquí es visible para el atacante.
3. **Del borde al origen**: el encabezado del certificado reenviado solo es confiable en la medida en que nadie más pueda llegar al origen ni definir el encabezado.

## Adversarios

| Adversario | Capacidades | Cubierto |
|---|---|---|
| Ladrón de tokens | Obtiene un token de logs, proxies, copias de seguridad, un servidor comprometido u otra app | Sí: el token no sirve sin la clave |
| Atacante de red | Observa o modifica el tráfico (por ejemplo, con una CA maliciosa que el usuario instaló) | Sí, para replay y robo de tokens; fije el servidor (pinning) para la confidencialidad |
| Ladrón de pruebas | Captura una prueba en tránsito o en un log | En gran parte: `jti`, `iat`, `htm`/`htu`, `ath` y el nonce limitan el reuso a la misma solicitud, en segundos, una vez |
| Clonador de la app | Copia los datos de la app a otro dispositivo | Sí: las claves no son exportables y no entran en copias de seguridad |
| Malware en un dispositivo sin root | Se ejecuta como otra app | Sí: Keychain y Keystore aíslan las claves por app |
| Atacante con root/jailbreak y la app en ejecución | Hace hooking de la app y le pide firmas a la clave | **No.** La clave no se puede extraer del hardware, pero puede usarse mientras el atacante controla el dispositivo. Las claves en software se pueden extraer |
| Atacante que llega directamente al origen | Evita el borde | **No**, salvo que el despliegue lo impida (vea [Requisitos del servidor §5](server-requirements.md#5-borde-y-terminación-tls)) |

## Amenazas y mitigaciones

| # | Amenaza | Mitigación | Dónde |
|---|---|---|---|
| T1 | Reutilizar un access token robado desde otro dispositivo | `cnf.jkt` y/o `cnf.x5t#S256`; prueba o certificado obligatorios | Cliente, IdP, validador |
| T2 | Presentar un token vinculado como `Bearer` (downgrade) | `TokenBinding.check` lo rechaza en todas las fases (`BK-S1`) | Validador |
| T3 | Reutilizar una prueba capturada | `jti` único por `jkt` en la ventana; ventana de `iat`; nonce opcional del servidor | Validador, caché de replay compartida |
| T4 | Usar una prueba para otra URL o método | `htm` y `htu` comparados con la URL pública | Validador, encabezados del borde |
| T5 | Usar una prueba con otro token | `ath` debe coincidir | Validador |
| T6 | Falsificar una prueba con otra clave | Firma verificada; `jkt` debe ser igual a `cnf.jkt` | Validador |
| T7 | Confusión de algoritmos (`none`, `HS256`, clave privada incrustada) | Solo los algoritmos de la lista configurada (por defecto ES384 y ES256); la curva la fija `alg`, `jwk` pública, en esa curva, sin `d`; `crit` rechazado | Validador |
| T8 | Diferencias entre parsers (miembros duplicados, datos sobrantes) | Parser JSON estricto | Validador |
| T9 | Envenenar la caché de replay con pruebas inválidas | El `jti` solo se registra después de todas las demás verificaciones, y la firma se verifica antes del nonce y la caché (probado en Lean: `bad_signature_rejected_early`) | Validador |
| T10 | Refresh token robado | Refresh token vinculado a la clave DPoP | IdP |
| T11 | Encabezado de certificado reenviado falsificado | El borde borra las copias entrantes; el origen solo es accesible a través del borde | Despliegue |
| T12 | Un certificado antiguo sigue funcionando después de renovar o revocar | Clave nueva por generación; `resetConnections`; validez corta; CRL/OCSP | Cliente, PKI, borde |
| T13 | Enrolamiento de un dispositivo falso o emulador | Atestación verificada antes de emitir; desafío atado a la sesión | Servicio de enrolamiento |
| T14 | Reloj del dispositivo incorrecto que causa fallos o pruebas de larga vida | `iat` con el reloj corregido por el servidor; un reintento al corregir el reloj | Cliente, validador |
| T15 | Bucles de reintento infinitos | Como máximo un reintento por llamada; nunca ante `invalid_token` | Cliente |
| T16 | Una redirección lleva la prueba y el token a otro host | Redirecciones desactivadas con DPoP | Cliente |
| T17 | Secretos en logs y errores | Los errores solo llevan motivos; se registra el `jkt`, nunca pruebas ni tokens | Todos |
| T18 | Claves restauradas en un dispositivo nuevo o después de reinstalar | Elementos `ThisDeviceOnly`; claves del Keystore fuera de copias de seguridad; `ReinstallGuard` | Cliente |
| T19 | Caché de replay no disponible | El despliegue decide rechazar | Despliegue |

## Reglas de diseño que lo protegen

- Solo los algoritmos configurados (por defecto ES384 y ES256, S-0064). La curva la fija `alg`; no se negocia nada más.
- Cada envío, incluidos los reintentos, lleva una prueba nueva.
- Las pruebas nunca se guardan ni se reutilizan.
- El anti-downgrade se aplica en todas las fases del despliegue.
- Claves por propósito: una clave DPoP por sesión de login, una clave mTLS por generación de certificado.
- Sin autenticación del usuario en cada uso de la clave: haría que cada solicitud dependiera de la biometría sin proteger contra un atacante que ya controla el dispositivo desbloqueado.
- Sin dependencias en tiempo de ejecución en `core`, `server` y el paquete Swift.

## Verificación formal

El validador, el anti-downgrade, la frescura, la lógica de reintento del cliente y las codificaciones están modelados en Lean 4, con 43 teoremas y ningún `sorry`. Destacados:

- `validate_sound`: una prueba aceptada cumple todas las verificaciones.
- `no_replay`: después de aceptarla, ninguna prueba con el mismo `(jkt, jti)` pasa.
- `jkt_bound_requires_dpop`, `x5t_bound_requires_certificate`: anti-downgrade.
- `ttl_suffices`: expirar las entradas de la caché después de `maxAge + skew` no abre ninguna ventana.
- `at_most_two_sends`, `invalid_token_not_retried`: límites de reintento del cliente.

La base de confianza importa tanto como las pruebas: la criptografía se asume, el vínculo entre el modelo y el código Swift, Kotlin, Go y de la integración JVM no está mecanizado (se apoya en los vectores compartidos y las pruebas), y el parser JSON, la normalización de `htu`, las pilas TLS y el hardware seguro quedan fuera del modelo. Lea [`formal/README.es.md`](../../formal/README.es.md) antes de citar las pruebas en una evaluación.

## Fuera del alcance

Possessio **no** ofrece:

- atestación de la app o del dispositivo (expone el material; el servidor lo verifica);
- protección contra ingeniería inversa, hooking o manipulación de la app en ejecución;
- la PKI que emite los certificados de los dispositivos;
- la política de sesión, refresh y logout del servidor de autorización;
- confidencialidad del tráfico más allá de TLS (use pinning de certificado para eso).

## Dispositivos con root o jailbreak

Una clave en hardware no se puede copiar fuera del dispositivo, pero un atacante que controla el dispositivo puede pedirle firmas. Las claves en software, usadas cuando no hay hardware, se pueden extraer. Registre `KeyProtection` en la telemetría, combínelo con los resultados de la atestación y decida su política para dispositivos sin claves en hardware (permitir, restringir funciones o rechazar).

## Lista de verificación de endurecimiento

- [ ] Anti-downgrade aplicado en todos los lugares donde se aceptan tokens vinculados.
- [ ] Caché de replay compartida y atómica; rechazo ante fallos.
- [ ] `maxAge` corto (60 s) con nonces obligatorios en las APIs sensibles.
- [ ] Refresh tokens vinculados a la clave DPoP.
- [ ] El borde elimina los encabezados de certificado entrantes; el origen no es accesible directamente.
- [ ] Certificados de dispositivo de corta duración y revocables.
- [ ] Atestación verificada en el enrolamiento.
- [ ] `KeyProtection` y motivos de rechazo en la telemetría.
- [ ] Pinning del certificado del servidor en la app.
- [ ] Ningún token ni prueba en logs, reportes de fallos o analítica.
