# S-0039 · Catálogo de conformidade com as normas, um teste por cláusula

[English](S-0039-conformance.md) · **Português (Brasil)**

- Status: **proposto** 2026-11-29 (o mantenedor escolheu trazer o método Kanon do Basanos para a suite: a norma como oráculo, ligada à verificação automática); aguardando aceite do mantenedor
- Contexto: a suite verifica provas DPoP, tokens vinculados a certificado, JWS e dados de passkey com código Go próprio. Os testes de unidade cobrem o que os autores lembraram; nada listava quais frases normativas dos RFC 9449, 8705, 7515, 7519, 7638, 8725, 9068, 7636 e do WebAuthn Nível 3 estão provadas, quais não se aplicam e onde a suite desvia.
- Decisão: [conformance.pt-BR.md](../conformance.pt-BR.md), `BK-CF10..CF14`. (1) Um catálogo JSON estrito, uma entrada por cláusula, status `tested`, `not_applicable` ou `deviation`, com motivo nos dois últimos; (2) uma checagem por cláusula testada, pela API pública, os dois lados afirmados, vetores publicados usados literalmente; (3) um teste de completude falha com cláusula sem checagem ou checagem sem cláusula; (4) roda na lane `go` que já bloqueia, sem lane nova.
- Alternativas rejeitadas: rodar uma suíte de conformidade externa (nenhuma cobre as regras de DPoP e vínculo do gate; dependência de rede e manutenção); gerar checagens a partir do texto do RFC (frágil, ainda exige uma pessoa por cláusula); comentários soltos nos testes de unidade (sem checagem de completude, desvios se perdem).
- Consequências: 33 cláusulas hoje, 30 testadas, 2 não se aplicam, 1 desvio (RFC 9068 §4 `typ: at+jwt`, porque o Keycloak 26 assina access tokens com `typ: JWT`; o seguimento é uma configuração opcional). Ameaças ST-349..ST-351.
- Risco residual: o catálogo é tão completo quanto as cláusulas que alguém anotou; cláusula fora do catálogo não é checada (ST-350 cobre só declaração falsa, não omissão).
