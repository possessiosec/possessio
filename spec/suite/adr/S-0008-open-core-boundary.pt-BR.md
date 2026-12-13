# S-0008 · Fronteira do open core

[English](S-0008-open-core-boundary.md) · **Português (Brasil)**

- Status: **substituído** pela [S-0049](S-0049-agpl-and-activation.pt-BR.md) · aceito pelo mantenedor em 2026-11-27
- Contexto: a suíte pode se financiar com adapters comerciais de gateway e um console. Se alguma decisão de segurança existisse apenas em código pago, os usuários da edição gratuita teriam um produto mais fraco e ninguém de fora poderia revisar a parte que importa.
- Decisão: código aberto (Apache 2.0): SDKs de cliente, `possessio-server`, o gate, a suíte de contrato, os adapters Envoy, nginx e Kong, `possessio-keycloak`, `possessio-enroll`, empacotamento de PKI, a CLI e as bibliotecas de verificação para backends. Comercial: adapters para gateways comerciais (Apigee, Azure API Management e similares), o console (dashboards de rollout, inventário, fluxo de modos com aprovações) e suporte. Os adapters pagos não contêm lógica de validação e passam no contrato aberto.
- Alternativas rejeitadas: recursos pagos no validador (segurança atrás de um paywall); tudo gratuito, sem caminho de receita (risco de sustentabilidade para um componente de segurança).
- Consequências: o repositório comercial depende do aberto, nunca o contrário; a marca "Possessio" continua fora da licença, como hoje.
