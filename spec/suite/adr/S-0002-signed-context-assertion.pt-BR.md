# S-0002 · Signed context assertion to the legacy backend

[English](S-0002-signed-context-assertion.md) · **Português (Brasil)**

- Status: **aceito** em 2026-11-27 · proposto em 2026-11-27
- Contexto: depois que o gate decide, o backend precisa saber quem chamou e de qual dispositivo. Headers simples só são confiáveis se ninguém mais puder alcançar o backend ou defini-los. No laboratório, um header de certificado forjado passou quando um hop intermediário estava acessível sem o edge.
- Decisão (variante B, a mais segura): o adapter encaminha `Possessio-Context`, um JWS assinado pelo gate (ES256, chave no KMS), vinculado a método, URL e id da requisição, válido por ≤ 30 s, apenas com identificadores (BK-X10..X15). Cada backend o verifica com a biblioteca verificadora da sua linguagem. Os headers simples `X-Possessio-User`/`-Device` ficam off. Eles são uma exceção, não um modo: são habilitados por backend somente quando `doctor --probe` mostra que o backend não consegue verificar o JWS, o hop é mTLS ou uma rede isolada (`trust: hop-mtls`), e o operador confirma o risco exibido pelo wizard. A exceção é registrada com responsável e validade, como no `monitor` (BK-X14).
- Alternativas rejeitadas: headers simples como fallback normal (variante A; um erro de rede vira falsificação de identidade para todo backend que os usa); apenas headers simples (um erro de rede vira falsificação de identidade); encaminhar o token original (o backend precisaria de lógica DPoP, e o token se tornaria reutilizável internamente); mTLS apenas no hop (prova o hop, não a requisição).
- Consequências: gestão de chaves para a chave da assertion (inventário, rotação, BK-X12); backends que verificam ganham defesa em profundidade; os que não verificam mantêm a regra do hop como única linha de defesa.
