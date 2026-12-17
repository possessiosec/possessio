# S-0070 · A sessão da aplicação é do primeiro usuário que provou posse com ela

[English](S-0070-app-session-owner.md) · **Português (Brasil)**

- Estado: **proposto** em 2026-12-17; aguarda o aceite do mantenedor
- Contexto: nas rotas de token o gate repassa o cookie de sessão da aplicação legada sem lê-lo. Um cliente com credenciais próprias válidas podia juntar o cookie roubado de outro cliente e ser atendido como ele, em todo modo. O laboratório legado já registrava o caso como limite conhecido (L1).
- Decisão: [app-session.pt-BR.md](../app-session.pt-BR.md), `BK-AS01..AS08`. O operador dá o nome dos cookies de sessão em `appSessions`; o primeiro usuário que passa com prova é dono da sessão, e depois só a prova dele a carrega. A regra roda por último, só recusa, e trata o guarda mudo como recusa. Sem o bloco, desligada.
- Alternativas rejeitadas: aprender o dono pelo `Set-Cookie` da aplicação (o gate não vê respostas, e a resposta do login não diz quem a aplicação acha que é o usuário); trocar o cookie por um do gate (muda o que o backend recebe e pede um processador de respostas); exigir `dbsc` em toda rota (o cliente nativo não tem essa sessão).
- Consequências: uma ida ao Redis por pedido com cookie declarado, duas no primeiro uso; o usuário do gate no Redis ganha `GETEX` num padrão novo de chave, então a instalação existente atualiza esse arquivo antes de ligar o bloco.
- Risco residual: vale o primeiro uso (ST-1094).
