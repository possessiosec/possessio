# Verificación formal (Lean 4)

[English](README.md) · [Português (Brasil)](README.pt-BR.md) · **Español** · [简体中文](README.zh-Hans.md)

> Traducción de la versión en inglés. Si difieren, prevalece la [versión en inglés](README.md).

Modelos en Lean 4 de las reglas de `spec/README.md` y pruebas de que tienen las propiedades de
seguridad que la biblioteca promete. **436 teoremas**, ningún `sorry`, solo los axiomas estándar de
Lean (`propext`, `Classical.choice`, `Quot.sound`), verificados por `bun formal/check.ts`.

```bash
cd formal && lake build && lake exe vectors   # o, desde la raíz: bun formal/check.ts
```

## Lo que está probado

| Archivo | Teorema | En palabras |
|---|---|---|
| `Validator.lean` | `validate_sound` | Prueba DPoP aceptada ⇒ se cumplen todas las verificaciones del §6 (typ, alg, jwk, firma, htm, htu, iat, nonce, ath, jkt) y la caché solo gana el par (jkt, jti) de esa prueba |
| | `no_replay` | Una vez aceptada, ninguna prueba con el mismo (jkt, jti) pasa, con cualquier configuración |
| | `bad_signature_rejected_early` | Sin la clave (firma inválida), el rechazo ocurre antes del nonce, el jti y la caché: el atacante no envenena la caché de replay |
| | `jkt_bound_requires_dpop` | Un token con `cnf.jkt` solo pasa con el esquema DPoP y una prueba de la misma clave (anti-downgrade) |
| | `x5t_bound_requires_certificate` | Un token con `cnf.x5t#S256` solo pasa con el mismo certificado |
| | `bearer_only_when_unbound` | "Bearer" solo resulta para un token sin vinculación |
| | `accepted_request_proves_possession` | De punta a punta: una llamada aceptada con un token `cnf.jkt = k` trae una firma válida de la clave `k`, atada al token por `ath` |
| `Freshness.lean` | `ttl_suffices` | Borrar la entrada de la caché de replay después de `maxAge + skew` no abre ninguna ventana: la misma prueba ya falla en `iat` |
| | `nonce_valid_until_next_window`, `nonce_expires` | El nonce sin estado vale desde su emisión hasta el final de la ventana siguiente y luego expira (HMAC inyectivo como hipótesis) |
| `Client.lean` | `at_most_two_sends`, `invalid_token_not_retried`, `non_replayable_body_not_retried` | Como máximo un reintento, nunca ante `invalid_token`, nunca con un cuerpo no reenviable |
| | `jtis_distinct`, `retry_uses_fresh_nonce` | Cada envío tiene un `jti` nuevo; el reintento lleva el nonce que el servidor acaba de enviar |
| `Encoding.lean` | `decode_encode` | base64url sin padding: decodificar lo codificado devuelve los mismos bytes |
| | `alphabet_safe` | El alfabeto no tiene `"`, `\` ni `.` (JSON sin escape, JWT sin ambigüedad) |
| | `canonical_injective`, `jkt_identifies_key` | El JSON canónico de la RFC 7638 determina (x, y); con SHA-256 resistente a colisiones, jkt igual ⇔ clave igual |
| | `derToRaw_rawToDer`, `derToRaw_length` | DER ↔ R‖S es inversa para cualquier R y S de 32 bytes, y toda salida aceptada tiene 64 bytes |
| | `decodeCanonical_encode`, `canonical_spelling_unique`, `noncanonical_trailing_bits_rejected` | base64url canónico: una sola grafía por secuencia de bytes, así que la misma clave nunca genera dos `jkt` (se rechazan el relleno y los bits finales distintos de cero) |

### Suite de adopción (`Suite/`)

| Archivo | Teorema | En palabras |
|---|---|---|
| `Gate.lean` | `default_is_enforce`, `relaxed_mode_expires`, `relaxed_mode_lasts_at_most_30_days`, `gate_after_expiry_is_enforce` | Una ruta sin configuración es `enforce`; `monitor`/`off` pasan a `enforce` al vencer, como máximo 30 días después de configurarse (S-0003, BK-X1, BK-X4) |
| `Gate.lean` | `relaxed_mode_bounded_from_load`, `configValid_alone_unbounded`, `device_pass_needs_bound_subject`, `accepted_path_same_for_backend` | Con `config.MODE_SET_AT`, los 30 días cuentan desde el reloj del gate al cargar, y sin él un archivo válido quedaría relajado para siempre; un token verificado solo pasa la etapa de dispositivo con un `sub` vinculado al dispositivo (ST-116); una ruta aceptada nunca se reescribe y la decodificación de escapes no reservados del backend la deja igual (ST-115) |
| | `anti_downgrade_every_mode` | Lo vinculado (token con `cnf`, dispositivo registrado, sesión DBSC vinculada) sin su prueba se rechaza en todo modo (BK-X3) |
| | `enforce_allows_only_proven`, `fail_closed_enforce`, `fail_closed_monitor_when_bound` | `enforce` solo permite con todas las pruebas y dependencias disponibles; con una dependencia caída nunca permite, y `monitor` nunca permite una petición vinculada (BK-X5) |
| | `client_cannot_choose_mode` | Nada de lo que envía el cliente cambia el modo de la decisión (BK-X6) |
| | `adapter_forwards_only_allow` | El adaptador fino reenvía al backend si y solo si el veredicto del gate es `allow` (S-0001, BK-X21) |
| `Context.lean` | `context_lifetime_at_most_30s`, `context_accept_window`, `context_bound_to_request`, `context_replay_rejected`, `context_cache_ttl_suffices` | Un `Possessio-Context` aceptado vive como máximo 30 s, está ligado a `aud`, `htm` y `htu`, y un `jti` ya visto se rechaza (S-0002, BK-X10, BK-X11) |
| `Registry.lean` | `only_enroll_changes_state`, `audit_is_append_only`, `revocation_latency_bounded` | Solo `possessio-enroll` cambia el estado; la auditoría solo crece; la revocación llega a todo lector dentro del TTL de la caché (S-0006, BK-A30..A40) |
| `Policy.lean` | `unsigned_bundle_refused`, `rollback_refused`, `expired_bundle_refused`, `loosening_needs_two_parties`, `version_never_decreases`, `anti_downgrade_floor` | Solo paquetes firmados bajo la raíz fijada, más nuevos y vigentes; aflojar exige la segunda firma local; ningún paquete desactiva el anti-downgrade (BK-R12, BK-R14) |
| `Update.lean` | `good_list_at_most_three`, `rollback_within_last_three`, `rollback_target_is_good`, `critical_version_never_target`, `no_candidate_holds` | Como máximo tres versiones buenas; el rollback solo va a una de ellas, distinta de la actual y sin CVE crítica, nunca por debajo de N-2 (S-0012, BK-U41, BK-U42) |
| `Passkey.lean` | `passkey_ok_requires_same_key`, `step_up_requires_user_verification`, `challenge_single_use`, `bad_assertion_does_not_consume`, `key_mismatch_consumes`, `young_passkey_on_unknown_device_is_quarantined` | La aserción solo vale con prueba DPoP de la clave registrada con el challenge, para la misma operación, una vez; el challenge se consume solo tras aceptar WebAuthn; cuarentena de passkey reciente en dispositivo desconocido (BK-W4, BK-W12, BK-W14) |
| `Dbsc.lean` | `app_cookie_alone_never_authorizes`, `short_cookie_of_another_session_refused`, `expired_short_cookie_refused`, `refresh_only_with_registered_key` | La cookie de la aplicación sola nunca autoriza una ruta protegida; la renovación solo con la clave registrada (S-0009, BK-D20, BK-D21, BK-D30) |
| `Sensor.lean` | `configured_collector_starts_in_a`, `legacy_tier_starts_in_a`, `restart_same_binary_and_config_stays_in_a`, `new_binary_or_config_tries_b`, `no_automatic_return_to_b`, `every_fallback_recorded`, `at_most_one_change_per_run` | El sensor arranca en modo A si está configurado o en un nivel heredado, sigue en A tras reiniciar con el mismo binario y la misma configuración, y solo vuelve a probar B cuando uno de ellos cambia; ya en A, nada lo devuelve a B, y cada caída deja un registro con su motivo (BK-N56..N58) |
| | `mode_a_never_runs_indicators`, `fallback_does_not_change_uploads`, `cycle_within_budget`, `cycle_each_file_bounded` | En A ningún indicador corre en el host; la caída no cambia lo que se envía; un ciclo evalúa como máximo el presupuesto de archivos y bytes (BK-N52, BK-N55) |
| `Fence.lean` | `unauthentic_leaves_state`, `authentic_command_consumed`, `replay_refused`, `lastSeq_never_decreases`, `validity_at_most_15_minutes`, `apply_needs_threshold`, `apply_needs_matching_simulation`, `only_apply_creates_rule` | Un comando que falla en firma, plazo, host, repetición o número de firmas no cambia nada; el que pasa se consume aunque luego se rechace; `apply` necesita las firmas locales y una simulación de la misma regla de hasta 30 minutos que vio un origen permitido; la regla nace provisional y ninguna otra acción crea un bloqueo (BK-N112..N116, BK-N123) |
| | `unconfirmed_rule_rolled_back`, `no_provisional_rule_past_window`, `three_health_failures_remove`, `healthy_tick_resets_failures`, `start_drops_provisional`, `start_keeps_confirmed`, `clear_removes_rule` | Tras su ventana, la regla provisional desaparece en el ciclo siguiente; tres ciclos seguidos sin salud quitan la confirmada; al reiniciar solo vuelve la confirmada; `clear` la quita (BK-N117, BK-N118, BK-N120, BK-N122) |
| `Guard.lean` | `patch_only_restricts`, `more_patches_accept_less`, `patches_never_widen_contract`, `monitor_patch_never_denies`, `retired_patch_is_inert`, `enforced_patch_denies`, `contract_violation_denies`, `tighten_within_contract` | Añadir parches virtuales nunca deja pasar una petición rechazada (propiedad estructural); un parche en `monitor` o retirado no tiene efecto; un ajuste aceptado por el compilador solo estrecha los límites del contrato (BK-G13, BK-G31, BK-G35) |
| `Guard.lean` | `route_off_keeps_patches`, `unreadable_body_denies`, `body_patch_pass_needs_body` | Un parche en `enforce` rechaza en cualquier modo de ruta, incluso con el contrato de la ruta en `off` (P-E, ST-112); un parche de cuerpo cuenta un cuerpo ilegible como acierto, así que pasar exige un cuerpo legible que el parche no casó (A1, ST-117) |
| | `demotion_never_turns_off`, `expired_patch_stays_in_force`, `retire_needs_quiet_window`, `widening_never_automatic`, `promotion_needs_readiness`, `no_promotion_within_7_days_of_demotion` | La degradación automática solo va a `monitor`; un parche vencido sigue vigente; retirarlo exige 14 días sin coincidencias; la promoción automática nunca amplía, exige preparación y no corre en los 7 días tras una degradación (BK-G33..G35, BK-G62..G66) |
| `Deceive.lean` | `off_is_normal`, `exception_is_normal`, `divert_needs_signal_or_held`, `full_zone_never_diverts`, `monitor_never_diverts_new_session`, `held_session_never_returns`, `new_diversion_holds_for_max_session` | Con el módulo en `off` o el origen exceptuado vale la decisión del gate; solo una señal de alta confianza abre un desvío; con la zona llena nada se desvía; `monitor` no desvía sesiones nuevas; una sesión retenida no vuelve al backend real (BK-V10, BK-V11, BK-V13..V15) |
| | `recheck_never_leaves_off`, `recheck_never_turns_off`, `enforce_only_with_readiness`, `regression_returns_to_monitor`, `demote_from_enforce`, `demote_never_raises`, `demote_never_turns_off`, `ready_requires_zero_false_positives`, `ready_requires_window_and_events`, `ready_requires_convincing_fake`, `ready_requires_coverage` | Nada automático saca una ruta de `off` ni la pone allí; `enforce` solo con preparación, que exige cero falsos positivos, al menos 7 días, un evento, respuestas falsas convincentes y cobertura (BK-V11, BK-V16, BK-V17, BK-V41) |
| `WafOrder.lean` | `diverted_goes_to_zone`, `diverted_never_backend`, `held_session_never_backend`, `gate_divert_never_backend` | With the diversion lookup up, an already diverted session goes to the zone and never to the real backend; a request the gate diverts never reaches the backend, with or without the WAF (S-0027, BK-V18, BK-WAF18) |
| | `backend_requires_gate_allow`, `waf_pass_is_gate_decision`, `waf_only_restricts`, `waf_never_diverts`, `waf_block_never_starts_diversion`, `lookup_down_is_normal_chain`, `client_header_ignored` | Only what the gate allowed reaches the backend; the WAF never changes the gate's decision, it only refuses, and a WAF block never starts a diversion; lookup down falls back to the normal chain; a client-sent diversion header does not count (S-0021) |
| `AuditChain.lean` | `chain_verifies`, `verified_tip`, `anchored_trail_is_original`, `tamper_detected`, `swap_detected`, `removal_detected`, `edit_without_rehash_detected` | With collision-free SHA-256 as a hypothesis (no new axiom), a trail that verifies and ends at the signed checkpoint holds exactly the original records, in order: changing, deleting, inserting, reordering or truncating is detected; this covers the sync events in the same chain (BK-X31, BK-T40..T44) |
| `History.lean` | `removal_detected`, `swap_detected`, `rehash_breaks_next`, `disk_line_younger_than_retention`, `rolling_purge_never_removes_hold`, `hold_purge_removes_only_expired`, `validated_entry_has_no_forbidden_field`, `granted_read_is_bounded`, `no_self_grant` | Device history (S-0043): with collision-free SHA-256 as a hypothesis, a subject's chain in an evidence package detects a middle line changed, removed or swapped; no line kept in memory or on disk reaches the retention; the 24-hour purge never removes a frozen package and the hold purge removes only expired ones; an accepted entry has no body, header, token or raw identifier field; a vault read needs another person's grant of at most 8 hours, current and covering the session (BK-DH07, BK-DH08, BK-DH14, BK-DH15, BK-DH01, BK-EV04) |
| `Sync.lean` | `apply_requires_control`, `loosening_requires_both`, `one_signature_cannot_loosen`, `apply_requires_anti_downgrade`, `changed_state_was_authorized` | Nothing applies without the control signature; loosening needs both parties; the anti-downgrade floor never leaves through a bundle (S-0024, BK-R14) |
| | `apply_increases_version`, `rollback_refused`, `same_version_never_applies`, `step_monotone`, `run_monotone`, `prefix_monotone`, `replay_is_noop` | Anti-rollback: only a higher version applies; the applied version is monotonic over any sequence of bundles; a replay applies nothing (BK-R12) |
| `Adapter.lean` | `decision_is_function_of_gate_output`, `decision_factors_through_gate`, `forward_only_if_gate_forwarded`, `status_and_mode_are_the_gates`, `gate_unavailable_fails_closed` | Translate and never decide: the final decision is a function of the gate's output only; with no answer from the gate, 503 with no mode (S-0023) |
| | `identity_never_reaches_gate`, `cert_header_only_from_edge`, `identity_stripped_before_backend` | A client identity header never reaches the gate and is always removed toward the backend; XFCC only from an edge caller (BK-X13, BK-E11) |
| `AdapterCode.lean` | `translateCode_nil`, `reserved_nil`, `identity_reaches_gate_only_if_pass`, `cert_to_gate_only_from_edge`, `fingerprint_only_from_edge`, `xfcc_stripped_unless_kept`, `identity_stripped_before_backend`, `decision_is_function_of_gate_output`, `gate_unavailable_fails_closed` | The adapter as the code is, next to the reference model (unchanged): challenge and risk-signal headers go to the gate, which consumes them; certificate and TLS fingerprint only from an edge caller; without an edge caller the XFCC is removed even if the client did not send it. `translateCode_nil` links the two: without pass-through headers, what reaches the gate equals `translate` |
| `CrlNumber.lean` | `next_accepted`, `regression_refused`, `publish_monotone`, `publish_isolated`, `accepted_is_last`, `no_republish`, `run_monotone` | The publisher `cRLNumber` counter: the chosen number is always accepted, a number lower or equal to the last is refused, each intermediate has its own, and the last number is monotonic over any sequence (BK-A27, ST-193) |
| `EdgeCert.lean` | `accept_implies_preParse`, `cert_der_too_large_rejected`, `chain_der_too_large_rejected`, `chain_too_deep_rejected`, `too_many_sans_rejected`, `too_many_extensions_rejected`, `unknown_critical_rejected`, `no_device_ca_anchor_rejected`, `weak_signature_rejected`, `weak_rsa_rejected`, `ed25519_rejected`, `tighter_limits_accept_less` | El certificado del cliente solo se acepta tras el chequeo de tamaño previo al parseo; exceder cualquier límite, una extensión crítica desconocida, SHA-1, MD5, RSA de menos de 2048 bits o Ed25519 en cualquier posición, o la falta de ancla en la CA de dispositivos rechazan; apretar límites nunca acepta más (BK-EX10..EX19) |
| | `base_block_kept`, `block_has_reason`, `monitor_never_blocks_beyond_base`, `expired_package_inert`, `rollback_refused`, `non_deny_rule_rejects_package`, `bad_signature_refused` | El parche virtual del WAF solo aprieta: ningún paquete libera lo que la base bloquea; `monitor` o un paquete vencido no cambian nada; se rechaza el paquete entero con serie no creciente, regla que no sea `deny` o firma inválida (BK-EX50..EX59) |

Los demás teoremas son lemas auxiliares; los 436 están en `Audit.lean`, que los lista desde el entorno de Lean. Las filas nuevas de `Gate.lean`, `Sync.lean` y `Fence.lean` y la sección "Link with the code" están, por ahora, solo en [inglés](README.md).

`lake exe vectors` ejecuta el modelo ejecutable contra `spec/vectors/vectors.json` (los mismos
vectores de las pruebas en Swift, Kotlin, del servidor y de la integración JVM): las conversiones DER y las coordenadas base64url coinciden.

### La decisión entera del gate (`Suite/GateFull.lean`, desde 2026-12-09)

`Suite.Full.decide` es una sola función para la decisión entera del gate, en el orden del gate. Su entrada es lo que cada pieza del gate responde sobre una petición. `go/gate/full_model_test.go` graba esas respuestas y la decisión del gate para 6.386 peticiones en `spec/contract/gate-full-observations.json`, y `check.ts` falla si el modelo decide distinto en alguna (tipo, motivo o registro del `jti`). `Suite/GateFullTheorems.lean` prueba propiedades para toda combinación de respuestas. Detalle, tabla de teoremas y límites: [README.md](README.md), sección "The whole gate decision".

### Módulos ligados al código (`OracleBind/`)

La misma ligación de la decisión del gate cubre otros nueve módulos. Para cada uno, una prueba Go pregunta a cada pieza del módulo por separado, ejecuta la decisión real sobre el mismo caso y graba ambas en `spec/contract/<módulo>-observations.json`; la prueba falla si el archivo versionado no es lo que el código produce hoy. `check.ts` ejecuta el modelo sobre cada entrada grabada (`lake exe oracle <módulo>`) y falla ante cualquier diferencia. En los módulos con estado, cada entrada es una secuencia de pasos y el modelo se compara en el resultado de cada paso y el estado posterior.

| Módulo | Código | Modelo | Entradas | Errores plantados en el código y detectados |
|---|---|---|---|---|
| Sincronización del panel | `go/cpsync` | `Sync.lean` | 4.098 | 4 de 4 |
| Fence del sensor | `go/sensor/internal/fence` | `Fence.lean` | 800 | 7 de 7 |
| Certificado del cliente en el servidor | `go/server` | `EdgeCert.lean` | 1.500 | 9 de 9 |
| Parche virtual del WAF | `go/waf/vpatch` | `EdgeCert.lean` | 1.500 | 8 de 8 |
| Guard | `go/guard` | `Guard.lean` | 1.500 | 5 de 5 |
| Desvío a la zona de engaño | `go/deceive` | `Deceive.lean` | 1.200 | 7 de 7 |
| Contador de `cRLNumber` | `go/pki` | `CrlNumber.lean` | 400 | 5 de 5 |
| Adaptador de gateway | `go/adapter/core` | `Adapter.lean` | 1.500 | 9 de 9 |
| Cadena de la pista de auditoría | `go/audit` | `AuditChain.lean` | 1.200 | 4 de 4 |

Los errores plantados son cambios pequeños en el código Go hechos por `bun formal/module-mutants.ts`; cuentan como detectados cuando el modelo pasa a discrepar del código o la propia prueba Go falla. En total, 58 de 58: SHA-1 y la extensión crítica desconocida en el certificado del cliente, que el verificador x509 de Go rechaza justo después, se detectan por el motivo del rechazo, que el modelo también da. En los cambios a los propios modelos, 30 de 30 son detectados. La ligación corrigió modelos del fence (reinicio), del certificado del cliente (RSA hasta 4096 bits, profundidad de la cadena verificada), del parche virtual (vigencia nula, emisión en el futuro, relectura) ; los teoremas se rehicieron sobre el modelo corregido. Del adaptador, el modelo de referencia no cambia y el comportamiento del código (cabeceras de paso al gate, XFCC armado por el adaptador, XFCC siempre retirado sin borde) entra al lado, en `AdapterCode.lean`. La ligación encontró, y ya está corregido, que el parche virtual aceptaba como relectura un paquete con la misma serie y otro contenido; ahora se rechaza con `vpatch.SERIAL_CONFLICT` y una alarma, y el paquete aceptado sigue vigente. No vale la pena probar la consola, el parser x509 de Go, Coraza y las primitivas criptográficas (base de confianza), la telemetría (no decide nada) ni la puntuación de riesgo del desafío (heurística). Aún sin ligación: sensor (modos A y B), historia del aparato, passkey, DBSC, `Possessio-Context`, paquete de política, registro, actualización y orden de la cadena de borde.

## Lo que **no** está probado (base de confianza)

Una prueba formal solo cubre lo que se modeló. Queda fuera, y debe decirse en cualquier informe:

1. **Criptografía como hipótesis.** ECDSA P-256 (infalsificabilidad), SHA-256 (resistencia a
   colisiones) y HMAC (pseudoaleatoriedad) entran como oráculos o hipótesis (`sigOk`,
   `hH` inyectivo, `mac` inyectivo). Esto no se prueba en Lean sin un marco criptográfico
   con supuestos de dificultad; es el mismo supuesto de cualquier uso de ES256.
2. **Refinamiento no mecanizado.** Los modelos reflejan la lógica de `DPoPProofValidator`,
   `TokenBinding`, `PossessioClient`/interceptores y las codificaciones, pero la equivalencia con el
   código Swift, Kotlin, Go y de la integración JVM no es una prueba: se apoya en la misma estructura, en los vectores
   compartidos y en las pruebas de cada lenguaje.
3. **Fuera del modelo:** el parser JSON, la normalización de `htu` (solo probada con vectores), las pilas TLS,
   el Secure Enclave y el Android Keystore, los canales laterales, la concurrencia real de la caché de replay
   (el modelo asume la operación atómica que exige la interfaz `ReplayCache`).
4. **Abstracciones del validador:** `htm` comparado ya en mayúsculas; el límite de 8 KiB, el rechazo
   de `crit` y la coma en un encabezado único quedan en el código y en sus pruebas.
5. **Los modelos de la suite son modelos de decisión.** La firma JWS del gate, la verificación WebAuthn y la firma de renovación DBSC son oráculos (`sigOk`, `webauthnOk`); "todas las comprobaciones pasaron" y "dependencias disponibles" son entradas del modelo del gate, y la parte DPoP se prueba por separado en `Validator.lean`. Se supone que el consumo atómico del challenge y la caché del registro se comportan como exigen las interfaces.
6. **Reglas de la biblioteca aún sin modelar.** La comprobación del vínculo al dispositivo en el servidor (`DeviceBinding.check`, BK-S5), la rotación de la clave del nonce por `kid` (BK-S6; el modelo cubre la ventana, no el `kid`), la resolución del JWKS (BK-S7), el pinning SPKI (BK-C8), la clasificación de fechas del certificado (BK-C9) y la renovación del certificado (BK-M5) solo tienen pruebas y contrato. BK-S5 está previsto para el hito M0 de la suite.
7. **Los modelos de sensor, fence, guard y deceive siguen el código del 2026-11-28.** Presupuestos de tiempo, heap, carga del host, la estadística KS, las firmas Ed25519, el backend del firewall y la lectura de conexiones son entradas; el fence se modela de a un puerto. Tres comportamientos hallados en la revisión son decisiones abiertas y los modelos siguen el código sin probar nada sobre ellos: `confirm` tardío aceptado hasta el ciclo siguiente (ST-111), `apply` sobre una regla confirmada que no se confirma quita las dos (ST-110), y una sesión ya desviada sigue desviada cuando la ruta vuelve a `monitor` (ST-114). El modelo del guard también sigue el código en que el contrato `off` desactiva los parches (ST-112).
8. **Los modelos de borde (`EdgeCert.lean`) son abstractos.** No prueban el parser x509 de Go ni Coraza: tamaños, SANs, extensiones y algoritmos llegan ya extraídos, y la decisión base del WAF y el casamiento de reglas son entradas. `issuedByDeviceCA` es un axioma del modelo, el resultado de `x509.Verify` contra el pool de la CA de dispositivos.

## TDD

Los enunciados llegaron primero, todos con `sorry` (commit `test(formal)`), y las pruebas después.
`check.ts` falla si aparece un `sorry`, una advertencia de build o un axioma fuera de la lista (probado
inyectando un `sorry` a propósito).
