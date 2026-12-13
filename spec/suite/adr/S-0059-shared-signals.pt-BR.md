# S-0059 · Shared Signals (CAEP) para o IdP do cliente

[English](S-0059-shared-signals.md) · **Português (Brasil)**

- Situação: **proposta**
- Contexto: revogar um aparelho o barra no gate, mas sessões e refresh tokens emitidos pelo IdP do cliente seguem vivos. OpenID SSF 1.0 e CAEP 1.0 definem como um serviço avisa o IdP. Detalhes: [shared-signals.pt-BR.md](../shared-signals.pt-BR.md).
- Decisão: `possessio-enroll` ganha um transmissor opcional (`go/ssf`) que implementa o notificador do cadastro: revogação manda CAEP `session-revoked`, matrícula manda `credential-change` (`create`). Os SETs são assinados em ES256 com chave de `go/keys` e entregues por push (RFC 8935) a partir de uma fila limitada em segundo plano, só `https`, sem redirecionamento, com novas tentativas (BK-SSF01..SSF07). Desligado sem configuração.
- Alternativas recusadas: chamar a API proprietária de revogação de cada IdP (uma integração por fornecedor, credencial com direitos amplos); o gate mandar os eventos (o gate está no caminho do pedido e não deve chamar para fora); levar dado do aparelho no evento (revela os aparelhos do usuário, e o IdP não precisa).
- Consequências: mais um destino de saída opcional para o `possessio-enroll`, que precisa estar liberado na política de saída; dois caminhos só de leitura no listener público.
- Questão aberta ao mantenedor: nenhuma nesta mudança. Receber eventos do IdP (por exemplo, a revogação de sessão dele encerrar as do aparelho) é decisão futura.
