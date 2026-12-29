# Recorrido visual

[English](../visual-tour.md) · [Português (Brasil)](../pt-BR/visual-tour.md) · **Español** · [简体中文](../zh-Hans/visual-tour.md)

Diagramas, animaciones y resultados medidos de Possessio en una sola página. Las figuras están en inglés. Cada número viene de una corrida de laboratorio o de un conteo sobre el repositorio, y el texto dice cuál. Las cajas con trazo discontinuo o punteado marcan lo que solo está especificado o es opcional; lo que ya existe se define en [Estado y hoja de ruta](roadmap.md).

## La máquina que hay que pedir

<img src="../visual/en/machine.svg" width="1000" alt="Máquina de la protección. Mínimo, por debajo del cual el instalador rechaza: Ubuntu Server 24.04 LTS amd64, 3 vCPU (4 con el engaño activo), 8 GB de memoria, 80 GB de SSD. Recomendado para producción: 4 vCPU, 16 GB, 120 GB de SSD.">

| | Mínimo (el instalador rechaza menos) | Recomendado para producción |
|---|---|---|
| Sistema | Ubuntu Server 24.04 LTS, amd64 | Ubuntu Server 24.04 LTS, amd64 |
| vCPU | 3 (4 con el engaño activo) | **4** |
| Memoria | 8 GB | **16 GB** |
| Disco | 80 GB SSD | **120 GB SSD** |
| Red | IP pública solo para la CDN, o detrás del balanceador | Igual, con IPv4 fija |

RHEL, Rocky Linux o AlmaLinux 9 (amd64) con SELinux en `enforcing` también sirven; la lista completa de sistemas aceptados está en el [README](../../README.es.md#instalar). El disco guarda cuatro versiones de las imágenes (la actual, dos anteriores y la del canario de actualización), cuotas de auditoría y una reserva para que nunca se llene; `install.sh check` muestra la cuenta exacta de su máquina. El servidor web heredado solo recibe el sensor, que solo lee.

## Cómo atraviesa una petición

<img src="../visual/en/request-flow.gif" width="900" alt="Animación: dispositivo, borde, Envoy, WAF, gate y aplicación heredada. Cada ataque se detiene en la capa que lo rechaza y el ataque seguro se desvía a la zona de engaño.">

Cada etapa rechaza lo que es barato rechazar, y lo caro solo corre para lo que pasó. El borde existente (CDN, F5 o similar) absorbe el volumen; Envoy aplica límites baratos; el WAF detiene ataques conocidos; el gate comprueba la posesión del dispositivo y el contrato de la ruta; el sensor vigila en el servidor heredado lo que esquiva el gate.

## Re-onboarding de una cuenta heredada con passkey

<img src="../visual/en/reonboarding.gif" width="900" alt="Animación: passkey ligada al dispositivo, luego el login de siempre; Possessio registra qué passkey entró en qué cuenta; una señal de ataque suspende la credencial; bajo ataque, passkey más DBSC y una cuenta por dispositivo.">

Primero la passkey, luego el login de siempre: el vínculo decide quién entra en qué cuenta. La caja discontinua (desviar el dispositivo sospechoso a la zona de engaño en lugar de rechazarlo) está especificada y aún no tiene código.

## Mapa de la suite

<img src="../visual/en/suite-map.svg" width="1240" alt="Mapa de todos los módulos de Possessio, cada bloque con el nombre de su módulo.">

## El Escudo, capa por capa

<img src="../visual/en/shield.svg" width="1260" alt="Diagrama del Escudo, desde quien llega hasta la aplicación heredada y la operación.">

## Dónde corre cada pieza

<img src="../visual/en/deployment.svg" width="1000" alt="Máquina de la protección con contenedores y el servidor web heredado con el sensor y el fence opcional.">

## Vista de bloques

<img src="../visual/en/architecture.svg" width="1000" alt="Vista C4 nivel 2 simplificada.">

## Resultados medidos

Los detalles de cada medición (máquina, número de corridas y límites) están en la [versión en inglés](../visual-tour.md#measured-results).

<img src="../visual/en/chart-tarpit.svg" width="520" alt="Freno progresivo de la zona de engaño: de unos 0,1 s a 15 s por petición del atacante.">

<img src="../visual/en/chart-dos-cpu.svg" width="440" alt="CPU del servidor heredado con una fuente inundando: 50 %, 16 %, 6 %."> <img src="../visual/en/chart-dos-p99.svg" width="440" alt="p99 del usuario legítimo: 256 ms, 96 ms, 92 ms.">

<img src="../visual/en/chart-slowloris.svg" width="440" alt="Conexiones lentas retenidas: 600, 0, 0."> <img src="../visual/en/chart-costly-route.svg" width="440" alt="Ruta cara: 1,4, 1,5 y 1,4 peticiones legítimas por segundo de 20.">

<img src="../visual/en/chart-gate-latency.svg" width="440" alt="Decisión del gate en p99: 1,8 ms."> <img src="../visual/en/chart-gate-memory.svg" width="440" alt="Memoria del gate: 24 MB.">

<img src="../visual/en/chart-path-signal.svg" width="440" alt="Señal de camino: 0,15 % de legítimos, 100 % de ataques.">

<img src="../visual/en/chart-battery.svg" width="440" alt="Batería ofensiva: 205 casos, 19 fallos reales, 1 fallo de diseño."> <img src="../visual/en/chart-poc-lab.svg" width="440" alt="Laboratorio de la prueba de concepto: 143 ataques, 0 lagunas.">

<img src="../visual/en/chart-ai-threats.svg" width="900" alt="20 amenazas de IA: calificación cualitativa en tres preguntas.">

La calificación de las 20 amenazas de IA es cualitativa, hecha sobre el modelo de amenazas, las specs y el código. No es una medición en producción.

## Contrainteligencia del engaño

<img src="../visual/en/deception-counterintelligence.svg" width="1008" alt="Zona de engaño aislada. Existe: datos sintéticos y credenciales señuelo. Planificado, en línea discontinua: mundo coherente por atacante, estado que permanece, respuestas con el aspecto de la aplicación, aviso al equipo y al SIEM cuando se prueba la zona y un detector independiente que mide desde fuera.">

Un atacante cuidadoso, o un agente de IA, comprueba si habla con la aplicación o con una imitación. El plan es que la zona supere esa comprobación y avise al equipo. Las cajas de línea discontinua todavía no tienen código; [Estado y hoja de ruta](roadmap.md) indica de qué dependen.
