# Pontuação de risco no gate e nota do navegador (`BK-RS`)

[English](bot-score.md) · **Português (Brasil)**

Decisão: [S-0033](adr/S-0033-bot-score.pt-BR.md). Parte do desafio anti-robô ([challenge.pt-BR.md](challenge.pt-BR.md), S-0032). Código: `go/challenge/score.go`, `go/gate`, `deploy/envoy/envoy.yaml`, `web/src/challenge.ts`.

## 1. Por quê

O desafio do S-0032 vale para todos e só sob ataque. A maior parte do tráfego de robôs e agentes de IA chega com a postura `normal`, de poucos clientes que destoam do resto: um handshake TLS que nenhum navegador faz, um endereço de datacenter, um ritmo de pedidos que nenhuma pessoa mantém. O gate vê tudo isso sem pedir nada ao usuário, então pode separar esses clientes e cobrar só deles. A biometria comportamental no navegador (mouse, digitação, toque) é um sinal mais fraco e mais arriscado: o cliente controla, é dado pessoal e penaliza quem usa teclado ou tecnologia assistiva. Ela entra só como sinal observado.

## 2. Sinais do servidor (`BK-RS1x`)

| ID | Regra |
| --- | --- |
| BK-RS10 | O fingerprint TLS vem só da borda: o `tls_inspector` do Envoy o calcula e uma mutação de cabeçalho antecipada escreve `possessio-tls-fingerprint: ja3:<md5>` (Envoy 1.34) ou `ja4:<a>_<b>_<c>` (versões com JA4), sobrescrevendo qualquer valor do cliente antes de qualquer filtro. O gate só o lê de um chamador de borda reconhecido e só quando há exatamente um. |
| BK-RS11 | Fingerprint que começa com uma entrada configurada (`tls.suspicious`, prefixos `ja3:` ou `ja4:`) soma `tls.points` (padrão 40, motivo `tls.LISTED`). |
| BK-RS12 | JA4 sem ALPN (primeira parte terminando em `00`) vindo de cliente cujo `User-Agent` diz ser navegador atual soma `tls.mismatchPoints` (padrão 30, `tls.UA_MISMATCH`). Cliente que não diz ser navegador não é penalizado por isso. |
| BK-RS13 | Listas de endereços (`addresses`: nome, CIDRs, pontos), como faixas de datacenter, saídas de Tor ou a lista de reputação do próprio operador, somam seus pontos uma vez por lista (`address.<nome>`). As listas são arquivos que o operador entrega; o gate nunca chama serviço externo de reputação. |
| BK-RS14 | Ritmo, por sujeito (chave DPoP, senão endereço), por instância do gate, nos últimos 16 pedidos: mais de `rhythm.maxPerSecond` (padrão 20) em um segundo soma `rhythm.points` (`rhythm.RATE`); nove pedidos ou mais com intervalo médio entre 0,2 s e 30 s e coeficiente de variação abaixo de 5 % somam `rhythm.regularPoints` (`rhythm.REGULAR`, um metrônomo). No máximo `rhythm.maxSubjects` sujeitos guardados (padrão 100 000); os parados saem primeiro. |

## 3. Da nota ao desafio (`BK-RS2x`)

| ID | Regra |
| --- | --- |
| BK-RS20 | `mode` é `monitor` (padrão) ou `enforce`. Em `monitor` a nota só é registrada. Em `enforce`, com `threshold` pontos ou mais (padrão 50), o pedido recebe o desafio mesmo em postura `normal`, com `1 + (pontos − limiar) / 25` bits a mais, no máximo 6, nunca acima de 26 no total. |
| BK-RS21 | Solução ou passe vale com a dificuldade pedida agora menos 2 bits, nunca abaixo da dificuldade da postura, para que a nota oscilar entre emitir e resolver não vire laço. O passe registra os bits pagos. |
| BK-RS22 | Com provedor externo, cliente acima do limiar recebe a prova de trabalho nativa com os bits a mais; token do provedor só vale a dificuldade da postura. |
| BK-RS23 | A nota nunca recusa pedido, nunca passa por cima de uma recusa e nunca tira a isenção de aparelho cadastrado. |

## 4. Observação (`BK-RS3x`)

| ID | Regra |
| --- | --- |
| BK-RS30 | Todo pedido liberado ou desafiado leva a nota nos metadados dinâmicos do `ext_authz`: `possessio_risk_points`, `possessio_risk_reasons` e, quando houver, `possessio_behavior_score` e `possessio_behavior_source`, para o log de acesso do Envoy. |
| BK-RS31 | `possessio-tls-fingerprint` e `possessio-behavior` são sempre tirados antes do backend. |

## 5. Nota do navegador (`BK-RS4x`)

| ID | Regra |
| --- | --- |
| BK-RS40 | O SDK web aceita um provedor opcional `behavior` que devolve uma nota de 0 (robô) a 1 (humano) e o nome da fonte, por exemplo um adaptador sobre o `bot-signal`. A biblioteca é escolhida e fixada por quem integra; o SDK não ganha dependência nova. |
| BK-RS41 | Só a nota sai do navegador, como `possessio-behavior: v=1;score=<0..1, 3 casas>[;source=<a-z0-9->]`. Nunca teclas, conteúdo digitado, rastros do ponteiro ou leituras de sensor. |
| BK-RS42 | O gate lê o cabeçalho de forma estrita (até 256 bytes, `v=1`, nota em [0, 1]) e só o registra; não soma pontos. Cabeçalho malformado é registrado como `behavior.MALFORMED`. Usá-lo na nota é uma decisão à parte, depois do período de observação. |
| BK-RS43 | Provedor que falha ou demora nunca quebra a chamada: o cabeçalho só fica de fora. O app não consegue definir `possessio-behavior`, `possessio-pow`, `possessio-pass` nem `possessio-tls-fingerprint` pelos próprios cabeçalhos. |
| BK-RS44 | O SDK web resolve o desafio nativo (`429` com `pow`) com WebCrypto, até `maxChallengeBits` (padrão 22), repete uma vez com proof DPoP novo e guarda o `possessio-pass` por origem até `clearNonces`. Desafio de provedor externo e os mais difíceis voltam ao app como o `429`. |

## 6. Configuração

O bloco é o mesmo da versão em inglês (§6).

## 7. Ameaças

As ameaças ST-273 a ST-282 estão na tabela da versão em inglês (§7), com o mesmo texto de mitigação e risco residual.

## 8. Fora daqui

- Injetar script nas páginas HTML legadas pelo proxy. Exigiria reescrever respostas (CSP, compressão, cache) e transformaria um script de terceiro numa porta de entrada em todas as páginas. Só volta a ser avaliado se a observação do BK-RS42 mostrar valor, opcional e por rota.
- Apps nativos (Android, iOS) não mandam nota do navegador: nas rotas com aparelho cadastrado eles já provam o aparelho.
- JA4 no Envoy de referência: a versão testada aqui (1.34) só tem JA3; a configuração mostra a troca para JA4.
- O sinal de caminho aprendido (S-0030) ainda não está na `main`; quando entrar, vira mais um sinal aqui.
