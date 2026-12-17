# 形式化验证（Lean 4）

[English](README.md) · [Português (Brasil)](README.pt-BR.md) · [Español](README.es.md) · **简体中文**

> 本文译自英文版。如有出入，以[英文版](README.md)为准。

用 Lean 4 对 `spec/README.md` 中的规则建模，并证明它们具备库所承诺的安全属性。
**364 条定理**，没有任何 `sorry`，只使用 Lean 的标准公理
（`propext`、`Classical.choice`、`Quot.sound`），由 `bun formal/check.ts` 检查。

```bash
cd formal && lake build && lake exe vectors   # 或在根目录运行：bun formal/check.ts
```

## 已证明的内容

| 文件 | 定理 | 含义 |
|---|---|---|
| `Validator.lean` | `validate_sound` | 证明被接受 ⇒ 第 6 节的所有检查都成立（typ、alg、jwk、签名、htm、htu、iat、nonce、ath、jkt），且缓存只新增该证明的 (jkt, jti) 对 |
| | `no_replay` | 一旦被接受，在任何配置下都不会再有相同 (jkt, jti) 的证明通过 |
| | `bad_signature_rejected_early` | 没有密钥（签名无效）时，拒绝发生在 nonce、jti 和缓存之前：攻击者无法污染重放缓存 |
| | `jkt_bound_requires_dpop` | 带 `cnf.jkt` 的令牌只有在使用 DPoP 方案并提供同一密钥的证明时才能通过（防降级） |
| | `x5t_bound_requires_certificate` | 带 `cnf.x5t#S256` 的令牌只有使用同一证书时才能通过 |
| | `bearer_only_when_unbound` | 只有未绑定的令牌才会得到 "Bearer" 结果 |
| | `accepted_request_proves_possession` | 端到端：对令牌 `cnf.jkt = k` 的调用被接受，意味着请求携带了密钥 `k` 的有效签名，并通过 `ath` 与该令牌绑定 |
| `Freshness.lean` | `ttl_suffices` | 在 `maxAge + skew` 之后删除重放缓存条目不会打开窗口：同一证明已经会在 `iat` 检查上失败 |
| | `nonce_valid_until_next_window`, `nonce_expires` | 无状态 nonce 从签发起到下一个窗口结束都有效，之后过期（以 HMAC 单射为假设） |
| `Client.lean` | `at_most_two_sends`, `invalid_token_not_retried`, `non_replayable_body_not_retried` | 最多重试一次，遇到 `invalid_token` 不重试，请求体不可重放时不重试 |
| | `jtis_distinct`, `retry_uses_fresh_nonce` | 每次发送都有新的 `jti`；重试携带服务器刚发送的 nonce |
| `Encoding.lean` | `decode_encode` | 无填充的 base64url：对编码结果解码得到相同字节 |
| | `alphabet_safe` | 字母表中没有 `"`、`\` 或 `.`（JSON 无需转义，JWT 无歧义） |
| | `canonical_injective`, `jkt_identifies_key` | RFC 7638 的规范 JSON 唯一确定 (x, y)；在 SHA-256 抗碰撞的前提下，jkt 相同 ⇔ 密钥相同 |
| | `derToRaw_rawToDer`, `derToRaw_length` | 对任意 32 字节的 R 和 S，DER ↔ R‖S 互为逆运算，且每个被接受的输出都是 64 字节 |
| | `decodeCanonical_encode`、`canonical_spelling_unique`、`noncanonical_trailing_bits_rejected` | 规范 base64url：每个字节序列只有一种写法，因此同一密钥永远不会产生两个 `jkt`（拒绝填充和非零尾比特） |

### 采用套件（`Suite/`）

| 文件 | 定理 | 说明 |
|---|---|---|
| `Gate.lean` | `default_is_enforce`、`relaxed_mode_expires`、`relaxed_mode_lasts_at_most_30_days`、`gate_after_expiry_is_enforce` | 未配置的路由为 `enforce`；`monitor`/`off` 到期后变为 `enforce`，期限最多 30 天（S-0003、BK-X1、BK-X4） |
| `Gate.lean` | `relaxed_mode_bounded_from_load`、`configValid_alone_unbounded`、`device_pass_needs_bound_subject`、`accepted_path_same_for_backend` | 有了 `config.MODE_SET_AT`，30 天从网关加载时的时钟算起，没有它，一个有效文件可以永远保持放宽；已验证的令牌只有在 `sub` 与设备绑定时才能通过设备环节（ST-116）；被接受的路径从不被改写，后端对非保留字符转义的解码不会改变它（ST-115） |
| | `anti_downgrade_every_mode` | 已绑定的对象（带 `cnf` 的令牌、已注册设备、已绑定的 DBSC 会话）缺少证明时在任何模式下都被拒绝（BK-X3） |
| | `enforce_allows_only_proven`、`fail_closed_enforce`、`fail_closed_monitor_when_bound` | `enforce` 只在所有证明和依赖都可用时放行；依赖不可用时从不放行，`monitor` 从不放行已绑定的请求（BK-X5） |
| | `client_cannot_choose_mode`、`adapter_forwards_only_allow` | 客户端发送的任何内容都不能改变模式；轻适配器仅在裁决为 `allow` 时转发（S-0001、BK-X6、BK-X21） |
| `Context.lean` | `context_lifetime_at_most_30s`、`context_accept_window`、`context_bound_to_request`、`context_replay_rejected`、`context_cache_ttl_suffices` | 被接受的 `Possessio-Context` 最多存活 30 秒，绑定 `aud`、`htm`、`htu`，已见过的 `jti` 被拒绝（S-0002、BK-X10、BK-X11） |
| `Registry.lean` | `only_enroll_changes_state`、`audit_is_append_only`、`revocation_latency_bounded` | 只有 `possessio-enroll` 能改变状态；审计日志只增不减；吊销在缓存 TTL 内到达所有读取方（S-0006、BK-A30..A40） |
| `Policy.lean` | `unsigned_bundle_refused`、`rollback_refused`、`expired_bundle_refused`、`loosening_needs_two_parties`、`version_never_decreases`、`anti_downgrade_floor` | 只应用由固定根签名、更新且未过期的策略包；放宽需要本地第二签名；任何策略包都不能关闭反降级（BK-R12、BK-R14） |
| `Update.lean` | `good_list_at_most_three`、`rollback_within_last_three`、`rollback_target_is_good`、`critical_version_never_target`、`no_candidate_holds` | 最多保留三个良好版本；回滚只指向其中一个非当前且无严重 CVE 的版本，绝不低于 N-2（S-0012、BK-U41、BK-U42） |
| `Passkey.lean` | `passkey_ok_requires_same_key`、`step_up_requires_user_verification`、`challenge_single_use`、`bad_assertion_does_not_consume`、`key_mismatch_consumes`、`young_passkey_on_unknown_device_is_quarantined` | 断言只在使用与 challenge 一同记录的密钥的 DPoP 证明、同一操作、一次性时有效；只有 WebAuthn 通过后才消耗 challenge；新注册的 passkey 在未知设备上进入隔离（BK-W4、BK-W12、BK-W14） |
| `Dbsc.lean` | `app_cookie_alone_never_authorizes`、`short_cookie_of_another_session_refused`、`expired_short_cookie_refused`、`refresh_only_with_registered_key` | 应用自身的 cookie 单独永远不能授权受保护路径；刷新只接受已注册的密钥（S-0009、BK-D20、BK-D21、BK-D30） |
| `Sensor.lean` | `configured_collector_starts_in_a`、`legacy_tier_starts_in_a`、`restart_same_binary_and_config_stays_in_a`、`new_binary_or_config_tries_b`、`no_automatic_return_to_b`、`every_fallback_recorded`、`at_most_one_change_per_run` | 配置要求或处于旧版层级时，传感器以 A 模式启动；以相同二进制和配置重启后仍为 A，只有其中之一改变才再试 B；进入 A 后不会自动回到 B，每次回退都带一条记录及原因（BK-N56..N58） |
| | `mode_a_never_runs_indicators`、`fallback_does_not_change_uploads`、`cycle_within_budget`、`cycle_each_file_bounded` | A 模式下主机上不运行任何指标；回退不改变上传内容；每个周期评估的文件数和字节数不超过预算（BK-N52、BK-N55） |
| `Fence.lean` | `unauthentic_leaves_state`、`authentic_command_consumed`、`replay_refused`、`lastSeq_never_decreases`、`validity_at_most_15_minutes`、`apply_needs_threshold`、`apply_needs_matching_simulation`、`only_apply_creates_rule` | 签名、时效、主机、重放或签名数检查失败的命令不改变任何状态；通过的命令即使随后被拒也会被消耗；`apply` 需要本地签名数和 30 分钟内同一规则、看到允许来源的模拟；规则以临时状态安装，其他动作不会创建阻断（BK-N112..N116、BK-N123） |
| | `unconfirmed_rule_rolled_back`、`no_provisional_rule_past_window`、`three_health_failures_remove`、`healthy_tick_resets_failures`、`start_drops_provisional`、`start_keeps_confirmed`、`clear_removes_rule` | 窗口过后，临时规则在下一周期被移除；连续三次健康检查失败移除已确认规则；重启后只恢复已确认规则；本地 `clear` 移除规则（BK-N117、BK-N118、BK-N120、BK-N122） |
| `Guard.lean` | `patch_only_restricts`、`more_patches_accept_less`、`patches_never_widen_contract`、`monitor_patch_never_denies`、`retired_patch_is_inert`、`enforced_patch_denies`、`contract_violation_denies`、`tighten_within_contract` | 增加虚拟补丁永远不会放行被拒绝的请求（结构性质）；`monitor` 或已退役的补丁无效；编译器接受的收紧只会缩小合约的边界（BK-G13、BK-G31、BK-G35） |
| `Guard.lean` | `route_off_keeps_patches`、`unreadable_body_denies`、`body_patch_pass_needs_body` | `enforce` 补丁在任何路由模式下都会拒绝，包括路由合约为 `off` 的情况（P-E、ST-112）；读取请求体的补丁把无法读取的请求体视为命中，因此放行要求请求体可读且补丁未命中（A1、ST-117） |
| | `demotion_never_turns_off`、`expired_patch_stays_in_force`、`retire_needs_quiet_window`、`widening_never_automatic`、`promotion_needs_readiness`、`no_promotion_within_7_days_of_demotion` | 自动降级只到 `monitor`；过期补丁继续生效；退役需要 14 天无匹配；自动晋升从不放宽、需要就绪，且自动降级后 7 天内不运行（BK-G33..G35、BK-G62..G66） |
| `Deceive.lean` | `off_is_normal`、`exception_is_normal`、`divert_needs_signal_or_held`、`full_zone_never_diverts`、`monitor_never_diverts_new_session`、`held_session_never_returns`、`new_diversion_holds_for_max_session` | 模块为 `off` 或来源在例外列表时沿用网关自身决定；只有高置信度信号才会开启转移；区域已满时不转移；`monitor` 不转移新会话；被保持的会话不会回到真实后端（BK-V10、BK-V11、BK-V13..V15） |
| | `recheck_never_leaves_off`、`recheck_never_turns_off`、`enforce_only_with_readiness`、`regression_returns_to_monitor`、`demote_from_enforce`、`demote_never_raises`、`demote_never_turns_off`、`ready_requires_zero_false_positives`、`ready_requires_window_and_events`、`ready_requires_convincing_fake`、`ready_requires_coverage` | 自动机制不会让路由离开或进入 `off`；只有就绪才进入 `enforce`，就绪要求零误报、至少 7 天、至少一个事件、可信的伪造响应和覆盖率（BK-V11、BK-V16、BK-V17、BK-V41） |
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
| `EdgeCert.lean` | `accept_implies_preParse`、`cert_der_too_large_rejected`、`chain_der_too_large_rejected`、`chain_too_deep_rejected`、`too_many_sans_rejected`、`too_many_extensions_rejected`、`unknown_critical_rejected`、`no_device_ca_anchor_rejected`、`weak_signature_rejected`、`weak_rsa_rejected`、`ed25519_rejected`、`tighter_limits_accept_less` | 客户端证书只有先通过解析前的大小检查才会被接受；超出任一限制、任一位置出现未知关键扩展、SHA-1、MD5、低于 2048 位的 RSA 或 Ed25519，或锚点不在设备 CA，都会被拒绝；收紧限制永远不会接受更多（BK-EX10..EX19） |
| | `base_block_kept`、`block_has_reason`、`monitor_never_blocks_beyond_base`、`expired_package_inert`、`rollback_refused`、`non_deny_rule_rejects_package`、`bad_signature_refused` | WAF 虚拟补丁只收紧：任何补丁包都不会放行基础决策拦截的请求；`monitor` 或过期的包不改变任何结果；序号不递增、含非 `deny` 规则或签名无效的包整体被拒绝（BK-EX50..EX59） |

其余定理是辅助引理；全部 364 条由 `Audit.lean` 从 Lean 环境中列出。`Gate.lean`、`Sync.lean`、`Fence.lean` 的新增行以及 “Link with the code” 一节目前仅有[英文版](README.md)。

`lake exe vectors` 使用 `spec/vectors/vectors.json`（与 Swift、Kotlin、服务器端和 JVM 集成测试相同的向量）
运行可执行模型：DER 转换和 base64url 坐标均一致。

### 网关的完整决策（`Suite/GateFull.lean`，自 2026-12-09 起）

`Suite.Full.decide` 用一个函数描述网关的完整决策，顺序与网关一致。它的输入是网关各部件对一个请求的回答。`go/gate/full_model_test.go` 把 6,367 个请求的这些回答和网关的决定记录在 `spec/contract/gate-full-observations.json` 中；只要模型在任何一个请求上的决定不同（类型、原因或 `jti` 记录），`check.ts` 就失败。`Suite/GateFullTheorems.lean` 对所有回答组合证明性质。细节、定理表和局限见 [README.md](README.md) 的 “The whole gate decision” 一节。

### 与代码绑定的模块（`OracleBind/`）

网关决策所用的绑定方法现在还覆盖另外九个模块。每个模块都有一个 Go 测试：分别询问模块的每个部件，在同一案例上运行真实决策，并把两者写入 `spec/contract/<模块>-observations.json`；如果版本库中的文件不是代码今天产生的结果，测试失败。`check.ts` 在每条记录上运行模型（`lake exe oracle <模块>`），有任何差异即失败。对于有状态的模块，每条记录是一个步骤序列，逐步比较结果和之后的状态。

| 模块 | 代码 | 模型 | 记录数 | 代码中植入并被发现的错误 |
|---|---|---|---|---|
| 控制面同步 | `go/cpsync` | `Sync.lean` | 4,098 | 4/4 |
| 传感器 fence | `go/sensor/internal/fence` | `Fence.lean` | 800 | 7/7 |
| 服务器上的客户端证书 | `go/server` | `EdgeCert.lean` | 1,500 | 9/9 |
| WAF 虚拟补丁 | `go/waf/vpatch` | `EdgeCert.lean` | 1,500 | 8/8 |
| Guard | `go/guard` | `Guard.lean` | 1,500 | 5/5 |
| 转入欺骗区 | `go/deceive` | `Deceive.lean` | 1,200 | 7/7 |
| `cRLNumber` 计数器 | `go/pki` | `CrlNumber.lean` | 400 | 5/5 |
| 网关适配器 | `go/adapter/core` | `Adapter.lean` | 1,500 | 9/9 |
| 审计轨迹哈希链 | `go/audit` | `AuditChain.lean` | 1,200 | 4/4 |

植入的错误是 `bun formal/module-mutants.ts` 对 Go 代码做的小改动；当模型开始与代码不一致或 Go 测试本身失败时，计为被发现。共 58 个全部发现：客户端证书中接受 SHA-1 或未知关键扩展不改变决定（Go 的 x509 验证器随后会拒绝），但模型也给出拒绝原因，原因改变即被发现。对模型本身的改动，30 个全部发现。 绑定修正了 fence（重启）、客户端证书（RSA 上限 4096 位、按验证后链计深度）、虚拟补丁（零或负有效期、未来签发、重读）的模型，定理在修正后的模型上重新证明；适配器的参考模型不变，代码的行为（直通网关的头、适配器生成的 XFCC、非边缘调用方总是移除 XFCC）另立于 `AdapterCode.lean`。绑定发现并已修正：虚拟补丁曾把序号相同、内容不同的包当作重读接受；现在以 `vpatch.SERIAL_CONFLICT` 拒绝并告警，已接受的包继续生效。不值得证明的：控制台、Go 的 x509 解析器、Coraza 和密码学原语（可信基础）、遥测（不做决策）、挑战的风险评分（启发式）。尚未绑定：传感器（A/B 模式）、设备历史、passkey、DBSC、`Possessio-Context`、策略包、注册、更新和边缘链顺序。

## **未**证明的内容（可信基础）

形式化证明只覆盖被建模的部分。以下内容不在其中，任何评估报告都必须说明：

1. **密码学作为假设。** ECDSA P-256（不可伪造性）、SHA-256（抗碰撞性）和 HMAC（伪随机性）
   以预言机或假设的形式引入（`sigOk`、单射的 `hH`、单射的 `mac`）。没有带困难性假设的密码学框架，
   就无法在 Lean 中证明这些性质；这与任何使用 ES256 的场景的前提相同。
2. **精化关系未机械化。** 模型反映了 `DPoPProofValidator`、`TokenBinding`、
   `PossessioClient`/拦截器以及各编码的逻辑，但它们与 Swift、Kotlin、Go 和 JVM 集成代码的等价性并未证明：
   这依赖于相同的结构、共享的测试向量以及各语言的测试。
3. **模型之外：** JSON 解析器、`htu` 规范化（仅由测试向量检验）、TLS 协议栈、
   Secure Enclave 和 Android Keystore、侧信道、重放缓存的真实并发
   （模型假设 `ReplayCache` 接口要求的原子操作）。
4. **验证器的抽象：** `htm` 在比较时已是大写；8 KiB 限制、拒绝 `crit` 以及单个请求头中的逗号
   这几点留在代码及其测试中处理。
5. **套件模型是决策模型。** gate 的 JWS 签名、WebAuthn 验证和 DBSC 刷新签名都是预言机（`sigOk`、`webauthnOk`）；"所有检查通过"和"依赖可用"是 gate 模型的输入，DPoP 部分在 `Validator.lean` 中单独证明。假定 challenge 的原子消耗和注册表缓存按接口要求运行。
6. **库中尚未建模的规则。** 服务器端的设备绑定检查（`DeviceBinding.check`，BK-S5）、按 `kid` 轮换 nonce 密钥（BK-S6；模型覆盖时间窗口，不覆盖 `kid`）、JWKS 解析（BK-S7）、SPKI 固定（BK-C8）、证书日期分类（BK-C9）和证书续期（BK-M5）目前只有测试和契约覆盖。BK-S5 计划在套件的 M0 里程碑中建模。
7. **传感器、fence、guard 和 deceive 的模型遵循 2026-11-28 的代码。** 时间预算、堆、主机负载、KS 统计量、Ed25519 签名、防火墙后端和连接读取都是输入；fence 按单个端口建模。审查中发现的三个行为仍待决定，模型按现有代码建模，不对它们作任何证明：窗口过后到达的 `confirm` 在下一周期前仍被接受（ST-111）；在已确认规则上执行且未被确认的 `apply` 会把两条都移除（ST-110）；路由回到 `monitor` 后，已被转移的会话仍保持转移（ST-114）。guard 模型同样遵循合约为 `off` 时补丁失效的代码行为（ST-112）。
8. **边缘模型（`EdgeCert.lean`）是抽象的。** 不证明 Go 的 x509 解析器或 Coraza：大小、SAN、扩展和算法是已提取的输入，WAF 的基础决策和规则匹配也是输入。`issuedByDeviceCA` 是模型的公理，即针对设备 CA 池的 `x509.Verify` 结果。

## TDD

先写定理陈述，全部使用 `sorry`（提交 `test(formal)`），然后再补上证明。
如果出现 `sorry`、构建警告或列表之外的公理，`check.ts` 会失败（已通过故意注入 `sorry` 验证）。
