# S-0010 · Envoy como proxy de referência; nginx e Kong como adapters

[English](S-0010-envoy-reference-proxy.md) · **Português (Brasil)**

- Status: **aceito** pelo mantenedor em 2026-11-27 · proposto em 2026-11-27
- Contexto: a suíte precisa recomendar um proxy para deployments que não têm nenhum, e integrar com os que já existem. O Envoy tem uma API de decisão (`ext_authz`) que mantém a validação fora do processo do proxy, XFCC nativo com sanitização (`SANITIZE_SET`), rotação de certificados sem restart (SDS) e o comportamento do BoringSSL já testado no lab. O nginx pode delegar a decisão com `auth_request`, mas o encaminhamento de certificados e a sanitização de headers são configurações que o operador escreve à mão, e um módulo nativo significaria código C no caminho de dados.
- Decisão: o Envoy é o proxy de referência e o padrão do wizard quando não existe proxy (BK-E49, BK-L18). nginx e Kong são suportados como adapters que chamam a check API, sem módulo nativo. Nenhum dos dois é "mais seguro" por si só; o Envoy tem menos configurações sensíveis à segurança escritas à mão para esse uso, e o `doctor` verifica as que o nginx exige.
- Alternativas rejeitadas: um módulo C para nginx (código sem segurança de memória no caminho de dados, rebuild a cada versão do nginx); um proxy específico da Possessio (reinventar a terminação TLS); nenhuma recomendação (cada deployment diferente, mais difícil de revisar).
- Consequências: o lab, o `init --profile lab` e a documentação de referência usam Envoy; os adapters de nginx ganham casos de contrato próprios para remoção de headers e comportamento em falha do `auth_request`.
