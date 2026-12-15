# Política de seguridad

[English](SECURITY.md) · [Português (Brasil)](SECURITY.pt-BR.md) · **Español** · [简体中文](SECURITY.zh-Hans.md)

> Traducción de la versión en inglés. Si difieren, prevalece la [versión en inglés](SECURITY.md).

## Versiones soportadas

| Versión | Soporte |
|---|---|
| 0.x | correcciones de seguridad en la última versión menor |

Antes de la 1.0, la API puede cambiar entre versiones menores.

## Cómo reportar

No abra un issue público para vulnerabilidades. Envíe el reporte en privado:

<!-- security-contact:start (swap this block if the channel changes) -->
**Contacto de seguridad:** [reporte una vulnerabilidad en privado en GitHub](https://github.com/possessiosec/possessio/security/advisories/new) (GitHub Security Advisories).
<!-- security-contact:end -->

Incluya:

- versión y plataforma afectadas;
- pasos para reproducir o una prueba de concepto;
- impacto esperado.

Respuesta inicial en hasta 5 días hábiles. Divulgación coordinada: acordamos la fecha después de la corrección, con un plazo máximo de 90 días.

## Alcance y garantías

Possessio implementa el lado cliente y la validación en el servidor de DPoP (RFC 9449) y de tokens vinculados al certificado (RFC 8705). **No** reemplaza:

- la atestación de la app y del dispositivo;
- la protección contra ingeniería inversa y hooking de la app;
- la PKI que emite los certificados de los dispositivos;
- la política de sesión y de refresh del servidor de autorización.

En un dispositivo con root o jailbreak, una clave en software puede extraerse. Registre `KeyProtection` en la telemetría y decida la política para dispositivos sin hardware.

## Reglas de diseño que lo protegen

- Solo ES256. El validador rechaza `none`, `HS*`, `crit`, JWK con miembro privado y puntos fuera de la curva.
- JSON estricto en el servidor: se rechazan miembros duplicados, anidamiento profundo y datos después del objeto.
- Una prueba nunca se reutiliza: cada envío, incluido un reintento, genera un `jti` nuevo. Una prueba inválida no "quema" el `jti`.
- Como máximo un reintento por llamada (`use_dpop_nonce` o reloj incorrecto).
- Sin redirecciones con DPoP: la prueba se firmó para la URL original.
- Anti-downgrade: un token con `cnf.jkt` nunca pasa como Bearer; un token con `cnf.x5t#S256` nunca pasa sin el certificado.
- Los errores y los logs nunca llevan la prueba, el token ni la clave.

Vea también [Seguridad y modelo de amenazas](docs/es/security.md).
