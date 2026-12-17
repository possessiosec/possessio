# Dono da sessão da aplicação

[English](app-session.md) · **Português (Brasil)**

Decisão: [S-0070](adr/S-0070-app-session-owner.pt-BR.md). Código: `go/gate/appsession.go`. Modelo: `formal/PossessioFormal/Suite/AppSession.lean`.

## 1. O problema

A aplicação legada guarda a própria sessão num cookie que o gate não sabe ler. Numa rota de token, o gate confere o token e a prova de quem chama e repassa o cookie como veio. Um cliente da mesma aplicação, com conta, aparelho e chave próprios, pode então mandar as próprias credenciais válidas junto do cookie roubado de outra pessoa: o gate confere o ladrão, e a aplicação atende a vítima. O modo da rota não muda nada. Em modo relaxado, o cookie sozinho basta.

As rotas com sessão de navegador vinculada (`dbsc`) não têm esse furo: a sessão vinculada é registrada para o cookie da aplicação, e o gate pede a prova dela sempre que o cookie aparece ([S-0009](adr/S-0009-dbsc-terminated-at-gate.pt-BR.md)).

## 2. Configuração

```json
"appSessions": { "cookies": ["PHPSESSID", "connect.sid"], "ttlSeconds": 86400 }
```

`cookies` aceita de 1 a 8 nomes, como a aplicação os escreve. `ttlSeconds` vai de 300 a 2592000, 86400 por padrão; não pode ser menor que o tempo ocioso da própria aplicação. Sem o bloco, a regra fica desligada. O bloco mora no arquivo local do gate, e o plano de controle não o altera.

## 3. Regras

- **BK-AS01** O primeiro usuário que apresenta uma sessão declarada e passa cumprindo tudo o que a rota exige, inclusive a prova da chave, vira dono dela. Daí em diante a sessão só é repassada com a prova desse usuário, em todo modo.
- **BK-AS02** A regra só recusa. Roda depois da decisão e das extensões e nunca transforma recusa em passagem.
- **BK-AS03** Se o guarda dos donos não responde, o pedido que traz uma sessão declarada recebe 503 em todo modo.
- **BK-AS04** Grafias que algum backend lê como o mesmo cookie têm um dono só: caixa, percent-encoding em qualquer profundidade, aspas, espaços, os caracteres que o PHP troca no nome, os dois alfabetos base64 e o sufixo de nó do `JSESSIONID`. O mesmo nome com dois valores diferentes é recusado.
- **BK-AS05** Um nome declarado no caminho (`;jsessionid=`) ou na query é recusado: alguns backends leem a sessão dali.
- **BK-AS06** O pedido que só passa porque a rota está relaxada nunca vira dono, e o pedido recusado não vira dono de nada.
- **BK-AS07** O dono vale por `ttlSeconds`, e cada uso renova. O guarda só tem hashes do cookie e do sujeito, no Redis, em `possessio:appsess:`; o usuário do gate no Redis precisa de `+getex` e desse padrão de chave.

| Motivo | Status | Quando |
|---|---|---|
| `session.OTHER_SUBJECT` | 403 | a sessão é de outro usuário |
| `session.PROOF_REQUIRED` | 401 | a sessão tem dono e o pedido não prova ninguém |
| `session.AMBIGUOUS` | 401 | um nome, dois valores |
| `session.OUTSIDE_COOKIE` | 401 | o nome da sessão no caminho ou na query |
| `unavailable.SESSION_OWNERS` | 503 | o guarda não respondeu |

## 4. O que não cobre

- **BK-AS08** A regra aprende no primeiro uso. O cookie roubado antes de o dono usá-lo com prova fica com quem chegar primeiro. Se for o ladrão, o dono é recusado com `session.OTHER_SUBJECT`, que é sinal para investigar.
- Uma sessão que a aplicação lê de outro lugar (campo do corpo, cabeçalho próprio) fica fora.
- Duas pessoas que entram na aplicação pelo mesmo navegador sem que ela troque o cookie: a segunda é recusada até o cookie ser apagado. A aplicação que renova a sessão no login, como deve, não é afetada.
- Quem ainda não tem aparelho não é protegido por esta regra, porque nada do que manda prova quem é.

## 5. Ameaças

| ID | Fronteira | STRIDE | Ameaça | Controle | Regras | P×I | Risco |
|---|---|---|---|---|---|---|---|
| ST-1090 | TB1 → TB3 | S, E | Um cliente com credenciais próprias válidas junta o cookie roubado da aplicação de outro cliente e é atendido como ele | A sessão tem um dono só, o primeiro usuário que provou posse com ela; outro usuário é recusado em todo modo | BK-AS01, BK-AS06 | 4×5 | Crítico → Baixo depois do primeiro uso |
| ST-1091 | TB1 → TB3 | S | O cookie roubado vai sozinho numa rota em `monitor` ou `off` | A sessão com dono exige a prova dele em todo modo | BK-AS01 | 4×4 | Alto → Baixo depois do primeiro uso |
| ST-1092 | TB1 | T | O cookie é escrito de outro jeito, para o backend ler a mesma sessão e o gate outra, ou vai no caminho ou na query | Uma leitura só para todas as grafias conhecidas; recusa de dois valores e do nome fora do cookie | BK-AS04, BK-AS05 | 3×4 | Alto → Baixo |
| ST-1093 | TB4 | D | Derrubam o Redis para as sessões perderem o dono | Sem resposta é recusa, nunca "sem dono" | BK-AS03 | 2×4 | Médio |
| ST-1094 | TB1 → TB3 | S, D | O ladrão usa o cookie antes do dono e vira o dono | Limite aceito; a recusa do dono é registrada com motivo próprio | BK-AS08 | 2×5 | Alto |

## 6. Evidência

Testes em `go/gate/appsession_test.go`. Os teoremas do modelo incluem o próprio ataque (`stolen_session_refused`) e o limite aceito (`first_proven_user_wins_even_if_thief`); 1.200 sequências gravadas ligam o modelo ao código. O laboratório legado roda o ataque contra uma aplicação PHP sem alteração, com e sem o bloco (casos L1 e K2, `POSSESSIO_LAB_APP_SESSIONS=off`).
