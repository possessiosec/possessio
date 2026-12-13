# possessio-guard

[English](README.md) · **Português (Brasil)**

> Status: **em desenvolvimento** (marco M10, opcional, não bloqueia a 1.0). Spec: [`spec/suite/guard.md`](../../spec/suite/guard.pt-BR.md), decisão [S-0014](../../spec/suite/adr/S-0014-guard.pt-BR.md) (variante C). Sem dependências de runtime.

O guard limita **o que** um chamador autenticado pode mandar. Roda no núcleo de decisão do gate depois de identidade e posse (BK-E21) e só pode restringir o veredito do gate.

## O que está implementado

| Área | Tipos | Regras | Testes |
|---|---|---|---|
| Forma intermediária `possessio-guard/1`, bytes canônicos e SHA-256 | `ContractCompiler`, `ContractSet`, `Schema` | BK-G10, BK-G11 | GT-07 |
| Padrões em tempo linear (subconjunto RE2, Pike VM), custo checado na compilação | `LinearRegex` | BK-G11 | GT-07 |
| Importação de OpenAPI 3.0/3.1 (JSON, só `$ref` local, sem composição) | `OpenApiImporter` | BK-G10 | `CompilerTest` |
| Ambiguidade recusada, nunca normalizada; bytes originais repassados | `StrictJson`, `Target`, `Guard` | BK-G20..G22, BK-G24 | GT-04, GT-05, corpus de 48 casos |
| Contratos por rota, modos, recusas tipadas sem valores | `Guard`, `Decision`, `Violation` | BK-G12..G14 | GT-01..GT-03, GT-06 |
| Patches virtuais que só restringem, portão de CI, rebaixamento, validade, aposentadoria | `VirtualPatch`, `PatchCi`, `PatchLifecycle` | BK-G30..G35 | GT-08..GT-11 |
| Release pelo manifesto assinado do pipeline, janela N ∪ N-1, deriva | `ReleaseManifest`, `ReleaseBinding`, `DriftMonitor` | BK-G50..G52 | GT-12..GT-14 |
| Pacote assinado, duas pessoas para alargar, chave do plano de controle só aperta ou volta | `GuardBundle`, `BundleVerifier`, `ContractDiff`, `SignedEnvelope` | BK-G62, BK-G81, BK-R14 | GT-16 |
| Aprendizado como proposta, teto de 5 %, amostra separada, prontidão, promoção e rebaixamento automáticos | `Learner`, `Proposal`, `Readiness`, `Promoter` | BK-G60..G66 | GT-15, GT-17, GT-25 |
| SARIF 2.1.0 e JSON de pentest, entrada do assistente higienizada, rascunho nunca assinado | `Findings`, `AssistantInput`, `DraftIntake`, `PatchDraft` | BK-G80..G82 | GT-20 |
| Falha fechada, telemetria sem valores, latência por rota | `GuardService`, `GuardTelemetry`, `RecordingTelemetry` | BK-G90..G92 | GT-18, GT-19, GT-21 |
| Tipo e tamanho da resposta; cabeçalhos de resposta declarados | `ResponseCheck` | BK-G70, BK-G71 | `GateBridgeTest` |
| Ponte neutra com o `DecisionExtension` do gate | `GateBridge` | S-0001 | `GateBridgeTest` |

## Ainda não

- Predicados CEL entre campos: recusados pelo compilador até existir o checador de custo (BK-G11).
- `multipart/form-data` (BK-G23) e entrada YAML para `possessio-guard.yaml` (hoje JSON).
- O aprendizado só propõe `max_length` e `format` de campos de texto; faixas e enums ficam para depois.
- Ligação com `ext_proc` do Envoy, Coraza/CRS (BK-G15) e `doctor --probe` são do gate e dos adaptadores (M1, M4).
- O GT-21 é medido nos testes de unidade; a medição sob a carga de referência roda com a pilha Envoy.
- Tokens de fluxo e orçamentos (BK-F, M11).
