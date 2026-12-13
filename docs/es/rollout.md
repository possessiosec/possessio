# Despliegue sin romper versiones existentes de la app

[English](../rollout.md) · [Português (Brasil)](../pt-BR/rollout.md) · **Español** · [简体中文](../zh-Hans/rollout.md)

> Traducción de la versión en inglés. Si difieren, prevalece la [versión en inglés](../rollout.md).

Las versiones antiguas de la app siguen instaladas durante meses. Envían tokens bearer simples y ningún certificado de cliente. Un despliegue seguro las deja funcionar mientras las versiones nuevas quedan protegidas, y luego cierra la puerta en etapas que usted controla.

La regla que vale en **todas** las fases: un token vinculado nunca se acepta sin su prueba (anti-downgrade, `BK-S1`). Esta regla nunca rompe versiones antiguas, porque ellas nunca reciben tokens vinculados.

## Fases de DPoP

| Fase | App | IdP | Servidor de recursos | Criterio de salida |
|---|---|---|---|---|
| 0. Preparar | Publique la biblioteca con DPoP **desactivado** (modo heredado) | Sin cambios | Despliegue el validador en modo observación: registre lo que fallaría, no rechace nada | Los logs del validador no muestran falsos positivos en el tráfico real |
| 1. Vincular clientes nuevos | La versión nueva activa DPoP | Acepta pruebas DPoP; devuelve tokens vinculados a los clientes que las envían | Valida pruebas cuando están presentes; aplica anti-downgrade a los tokens vinculados; todavía acepta tokens bearer sin vinculación | Motivos de rechazo entendidos; problemas de `htu` y de reloj corregidos |
| 2. Exigir en versiones nuevas | Igual | Exige DPoP en el registro de cliente nuevo (o la versión de la app) | Igual | La mayoría de los usuarios activos en versiones con DPoP |
| 3. Imponer | Fuerza la actualización de las versiones antiguas | Deja de emitir tokens sin vinculación para clientes móviles | Rechaza tokens sin vinculación en las rutas protegidas | Tráfico heredado por debajo de su umbral |

Use un **registro de cliente separado** (`client_id`) para las versiones con DPoP, donde el IdP lo permita. Así la fase 2 es un cambio de configuración en lugar de código.

Active el nonce obligatorio solo cuando la fase 1 esté estable. Agrega un viaje de ida y vuelta por cada origen nuevo y por cada ventana de nonce.

## Agregar mTLS

mTLS llega después de imponer DPoP, encima de él.

| Fase | App | Infraestructura | Criterio de salida |
|---|---|---|---|
| 4. Enrolar | La versión nueva se enrola en segundo plano después del login y guarda el certificado, pero sigue llamando al hostname antiguo | CA de dispositivos y enrolamiento en marcha; hostname mTLS disponible | Tasa de éxito del enrolamiento por modelo de dispositivo y versión del sistema |
| 5. Usar mTLS | Los clientes enrolados llaman al hostname mTLS; los no enrolados se quedan en el antiguo | El gateway compara el certificado presentado con el registro de dispositivos; opcionalmente el IdP también escribe `cnf.x5t#S256` | Fallos de handshake y éxito de la renovación entendidos |
| 6. Imponer | Los clientes que no pueden enrolarse siguen su política (por ejemplo, funciones restringidas) | Rutas sensibles solo en el hostname mTLS | Política para dispositivos sin claves en hardware decidida |

Mantenga los hostnames separados durante toda la transición, para que las versiones antiguas nunca reciban una solicitud de certificado de cliente.

## Feature flags

Ambos clientes hacen opcional cada capa en tiempo de ejecución: `dpop: nil` / `mtls: nil` en Swift, omitiendo `.dpop()` / `.mtls()` en Kotlin. Contrólelas con configuración remota para desactivar una capa en una versión de la app, del sistema o un modelo de dispositivo sin publicar una versión nueva. Al desactivar DPoP en un cliente, asegúrese también de que reciba tokens sin vinculación, o el anti-downgrade lo rechazará.

## Qué monitorear

- Rechazos por `DPoPValidationException.Reason` y `TokenBindingException.Reason`, por versión de la app.
- Proporción de reintentos por `use_dpop_nonce` y por corrección de reloj.
- Distribución de `KeyProtection` (claves en hardware o en software).
- `KeyLostException` y errores del Keychain (restauraciones, reinstalaciones).
- Fallos de enrolamiento, renovación y handshake, por modelo de dispositivo.
- Latencia de la firma de la prueba en dispositivos Android de gama baja con StrongBox.
