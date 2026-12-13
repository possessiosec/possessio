# Ativação, licença e medição de uso

[English](licensing.md) · **Português (Brasil)**

> 0.1.0 · implementado em `go/license` e ligado ao `possessio-gate`. Decisão: [S-0049](adr/S-0049-agpl-and-activation.pt-BR.md). Licenças do código: [LICENSING.pt-BR.md](../../LICENSING.pt-BR.md).

## 1. Por quê

O código é aberto (AGPL-3.0-only no lado servidor, Apache-2.0 nos SDKs de cliente). O que se paga é um serviço: o feed de inteligência e regras, as atualizações assinadas, a console gerenciada e o SLA. O gate precisa saber se esse serviço está ativo e quanto dele é usado, sem nunca deixar um problema de cobrança virar problema de segurança ou indisponibilidade.

Três regras definem tudo o que vem abaixo:

1. **A licença nunca encosta numa decisão.** Licença vencida, ausente, inválida ou estourada não muda nada no que o gate deixa passar ou recusa. Ela só gera avisos e encerra o direito ao serviço pago.
2. **A conferência é offline.** O gate confere o token de licença contra uma raiz embutida no binário. Não precisa chamar ninguém para subir, para continuar rodando nem para proteger.
3. **O uso sai do próprio gate.** Aparelhos ativos e aplicações protegidas são contados a partir do log de decisão do gate, dentro da rede do cliente, e só números agregados saem de lá.

## 2. Termos

- **Ativação**: o registro único que dá ao gate o primeiro token. A faixa grátis também é um token registrado e assinado.
- **Token de licença**: JWS compacto ES256 assinado pela raiz de emissão da Possessio, com `typ` `possessio-license+jwt`.
- **Aparelho ativo**: uma chave de aparelho que o gate conferiu em pelo menos uma requisição que passou sem falha durante o mês civil (UTC). A chave é o thumbprint DPoP (`jkt`), senão o `x5t#S256` de um certificado de cliente conferido, senão o id do aparelho registrado. App de celular e navegador com chave vinculada contam do mesmo jeito.
- **Aplicação protegida**: uma origem (`https://host[:porta]`) de rota do gate que atendeu pelo menos uma requisição contada no mês. Várias rotas da mesma origem são uma aplicação; clientes iOS, Android e web da mesma API são uma aplicação.

## 3. Requisitos (`BK-LC`)

### Licença e proteção

| ID | Regra |
|---|---|
| BK-LC01 | Nenhum estado da licença muda uma decisão do gate. O código da licença recebe decisões já tomadas (como `DecisionLog`) e não tem referência ao gate; o pacote do gate não o importa. Gate sem registro, com token inválido, ainda não válido, vencido ou acima do limite protege exatamente como um válido. |
| BK-LC02 | O token é conferido offline contra as raízes de emissão embutidas no binário (`go/license/roots.json`, JWK EC P-256, `kid` = thumbprint RFC 7638). A árvore de código traz a lista vazia; o build de release acrescenta a chave pública de produção depois da cerimônia da raiz. Sem raiz, todo token é recusado e o gate roda sem registro. |
| BK-LC03 | JWS compacto, no máximo 8 KiB, cabeçalho exatamente `{"alg":"ES256","kid","typ":"possessio-license+jwt"}`, assinatura crua de 64 bytes. Qualquer outra coisa é `license.MALFORMED`; `kid` desconhecido é `license.UNKNOWN_ROOT`; assinatura errada é `license.BAD_SIGNATURE`. |
| BK-LC04 | O payload é JSON canônico RFC 8785 com exatamente `v` (1), `lic` e `sub` (ids `^[a-z0-9][a-z0-9-]{0,63}$`), `tier` (`free` ou `paid`), `iat` ≤ `nbf` < `exp` (segundos), `lim` `{"apps","devices"}` (inteiros ≥ 1) e `feat`. Membro faltando, sobrando ou fora da faixa é `license.SCHEMA`. Os motivos de recusa nunca trazem o token. |
| BK-LC05 | `feat` lista serviços pagos entre `feed`, `updates`, `console`, `sla`, sem repetir. Um token `free` não lista nenhum. |

### Estados e avisos

| ID | Regra |
|---|---|
| BK-LC10 | Estados: `unregistered` (sem token), `invalid` (token recusado), `not_yet_valid`, `valid`, `expired` (`now` ≥ `exp`), `over_limit` (aparelhos ou aplicações acima dos limites do token). Só `valid` com `tier` `paid` tem direito ao serviço pago. |
| BK-LC11 | Todo estado diferente de `valid`, e `expiring` (14 dias ou menos antes de `exp`), é aviso: uma linha no log do processo e um evento no log de decisão para o SIEM (`license.unregistered`, `license.invalid`, `license.not_yet_valid`, `license.expired`, `license.over_limit`, `license.expiring`), com `protection: unchanged`. O aviso se repete uma vez por dia enquanto durar. |
| BK-LC12 | Um token novo só substitui o atual se for conferido, tiver o mesmo `sub` e um `iat` não mais antigo que o atual (`license.CUSTOMER_MISMATCH`, `license.ROLLBACK`). Uma troca recusada mantém o token atual. |
| BK-LC13 | O token e o uso do mês ficam em `POSSESSIO_LICENSE_DIR` (diretório 0700, arquivos 0600, escrita atômica com fsync do diretório) e voltam no reinício. Arquivo de token que não confere vira aviso, nunca falha na subida. |

### Medição

| ID | Regra |
|---|---|
| BK-LC20 | Uma decisão só conta quando é `allow`, ou `monitor-allow` sem motivo de falha, e traz uma chave de aparelho conferida (§2). Recusas, desafios, passagens em monitor com falha e requisições sem chave não contam. |
| BK-LC21 | Os aparelhos são contados com um HyperLogLog de 2^16 registradores de um byte (64 KiB): contagem linear até 350 mil aparelhos, estimativa bruta acima disso, erro padrão de cerca de 0,41%. Os testes mantêm o erro abaixo de 2% de 1 a 1.000.000 de aparelhos. |
| BK-LC22 | Réplicas do gate se juntam pelo máximo de cada registrador; a junção de duas réplicas é igual à contagem da união. |
| BK-LC23 | O limite de aparelhos só é ultrapassado acima de `limite × 1,02`, para o erro da estimativa nunca fazer um cliente dentro do limite parecer acima dele. |
| BK-LC24 | Cada chave de aparelho entra no contador como SHA-256 de `possessio-meter/v1`, o id da licença, o mês e a chave; só os valores dos registradores ficam guardados. O estado gravado e o relatório não têm chave, thumbprint, certificado, usuário nem IP. O sal por licença e por mês impede ligar um aparelho entre meses ou entre clientes. |
| BK-LC25 | Aplicações só saem do gate como `AppID` = SHA-256 de `possessio-app/v1`, o id da licença e a origem. A origem em si fica no estado local. |
| BK-LC26 | Um mês fecha quando chega uma decisão contada do mês seguinte ou quando o relógio entra nele; registro atrasado de mês fechado é ignorado. A troca do id da licença fecha o mês corrente, para nenhum aparelho contar com dois sais no mesmo período. |

### Renovação, relatórios e serviço pago

| ID | Regra |
|---|---|
| BK-LC30 | Ativação manual: `POSSESSIO_LICENSE_FILE` aponta para o token entregue pelo registro. |
| BK-LC31 | Renovação: com o sync do plano de controle ligado, `POSSESSIO_LICENSE_URL` é buscada a cada hora com o certificado mTLS do sync do gate. A resposta é um token e passa pelas BK-LC03..LC05 e BK-LC12 como qualquer outro. O token atual vai ao endpoint do sync no cabeçalho `possessio-license`, para o serviço da Possessio decidir o que entrega; a verificação do bundle do sync não muda. |
| BK-LC32 | Relatório de uso: com o sync ligado, `POSSESSIO_USAGE_URL` recebe a cada hora um JSON canônico por mês: `v`, `lic`, `month`, `final`, `gate` (organização do certificado do sync), `at`, `status`, `devices`, `apps`, `appIds`, `hll` `{"p","registers"}`. Mês fechado (`final: true`) que não sai é reenviado no ciclo seguinte. Sem o sync, as URLs de renovação e relatório são erro de configuração; a medição roda do mesmo jeito e fica visível localmente. |
| BK-LC33 | Quem impõe o direito é o lado do serviço: os endpoints de feed, atualização e console da Possessio recusam ou reduzem o conteúdo para token sem direito. A conferência no gate é só informativa; sob a AGPL qualquer um pode removê-la, e nada na proteção depende dela. |
| BK-LC34 | Licença vencida nunca pode deixar a política do gate vencida. O plano de controle hospedado continua publicando a última política do cliente (rotas, CRL, CA de aparelhos, JWKS) com `nextUpdate` válido, sem conteúdo novo de feed, e oferece a política para exportação, para o cliente rodar o próprio plano de controle. Sem isso, a BK-R13 transformaria um atraso de cobrança em rotas `enforce` recusando tudo. |

## 4. Critérios de aceite

1. Token assinado por chave desconhecida, com payload alterado, `alg` diferente de ES256, payload não canônico, membro a mais ou token `free` com serviço é recusado com o motivo certo (BK-LC02..LC05).
2. Em cada estado, o aviso, o direito e a ausência de efeito na decisão batem com o §3 (BK-LC01, BK-LC10, BK-LC11).
3. Token mais antigo ou de outro cliente não substitui o atual (BK-LC12).
4. A estimativa fica dentro de 2% de 1 a 1.000.000 de aparelhos; juntar réplicas é igual a contar a união (BK-LC21, BK-LC22).
5. Só passagens conferidas contam; o estado gravado e o relatório não têm chave de aparelho nem origem em claro (BK-LC20, BK-LC24, BK-LC25).
6. Um reinício mantém o token e a contagem do mês; mês fechado que não saiu é enviado depois (BK-LC13, BK-LC32).

Testes: `go/license/license_test.go`, `go/cmd/possessio-gate/license_test.go`.

## 5. Formato do relatório

```json
{"apps":2,"appIds":["…"],"at":"2027-01-02T00:00:00Z","devices":2,"final":true,"gate":"acme",
 "hll":{"p":16,"registers":"…"},"lic":"lic-1","month":"2026-12","status":"valid","v":1}
```

Os membros vêm ordenados (RFC 8785). `registers` é o base64url sem preenchimento dos 65.536 registradores, para o serviço juntar as réplicas.

## 6. Configuração do gate

| Variável | Significado |
|---|---|
| `POSSESSIO_LICENSE_DIR` | Caminho absoluto e limpo do diretório de estado. Sem ele nada é gravado e a contagem recomeça com o processo. |
| `POSSESSIO_LICENSE_FILE` | Token de ativação entregue pelo registro. |
| `POSSESSIO_LICENSE_URL` | Endpoint de renovação (precisa do `POSSESSIO_SYNC_CONFIG`). |
| `POSSESSIO_USAGE_URL` | Endpoint do relatório de uso (precisa do `POSSESSIO_SYNC_CONFIG`). |

## 7. Ameaças

ST-550 a ST-569 estão reservadas para esta frente.

| ID | STRIDE | Ameaça | Mitigação | Regras | Residual |
|---|---|---|---|---|---|
| ST-550 | D | Um atraso de cobrança vira indisponibilidade: a conferência da licença ou o fim do feed pago bloqueia requisições | O código da licença não alcança uma decisão (sem referência ao gate, garantido por teste); o plano de controle hospedado continua assinando a última política depois do vencimento | BK-LC01, BK-LC34 | Baixo |
| ST-551 | S, E | Alguém forja um token para ter o serviço pago ou limites maiores | ES256 contra raiz embutida; cabeçalho e payload fechados; payload canônico; o lado do serviço confere o direito de novo | BK-LC02..LC05, BK-LC33 | Baixo |
| ST-552 | T | Um gate recompilado com raiz própria ou sem a conferência alega ter direito | Permitido pela AGPL para a conferência local; o serviço pago é imposto pelos endpoints da Possessio com o token e a identidade mTLS, não pelo gate | BK-LC33 | Aceito |
| ST-553 | T | Um token antigo (limites maiores, datas ainda válidas) é reapresentado para substituir um mais novo e mais restrito | Troca só com o mesmo cliente e `iat` igual ou mais novo | BK-LC12 | Baixo |
| ST-554 | I | A medição vaza para a Possessio quem usa o app do banco (chaves de aparelho, usuários, IPs) | Só saem do gate registradores HyperLogLog de hashes com sal e ids opacos de aplicação; nada identificável no estado nem no relatório | BK-LC24, BK-LC25 | Baixo |
| ST-555 | I | Os registradores são usados para testar se uma chave de aparelho conhecida esteve ativa (sonda de pertinência) | Sal por licença e por mês; o fornecedor vê registradores, não hashes; uma sonda positiva exigiria a chave do aparelho, que nunca sai dele | BK-LC24 | Baixo |
| ST-556 | T, R | O cliente conta a menos rodando réplicas que não reportam ou apagando o estado | Aceito: o relatório é a declaração do cliente; direito contratual de auditoria e comparação com o volume do log de decisão no SIEM | BK-LC32 | Aceito |
| ST-557 | D | Um atacante com muitas chaves DPoP novas infla a contagem de aparelhos e a conta do cliente | Só contam requisições que passaram no gate (BK-LC20): chave nova sem token vinculado válido e sem cadastro não passa em rotas `dpop+device`; rotas só `dpop` contam chaves com token válido | BK-LC20 | Médio |
| ST-558 | D | Resposta de renovação ou arquivo de estado malformado ou enorme derruba o gate | Limites de tamanho (token de 8 KiB, estado de 256 KiB), parser estrito, recusa vira aviso | BK-LC03, BK-LC13 | Baixo |
| ST-559 | T | O erro da estimativa empurra um cliente logo abaixo do limite para avisos de `over_limit` e perda do direito | Folga de 2% acima do limite, cinco vezes o erro padrão | BK-LC21, BK-LC23 | Baixo |
| ST-560 | R | Um mês que não saiu se perde e o fornecedor cobra por uma contagem parcial | Meses fechados ficam na fila até sair; o relatório parcial vai marcado `final: false` | BK-LC32 | Baixo |

## 8. Ainda não coberto

- Navegadores vinculados só por sessão DBSC (sem DPoP nem certificado de cliente) não são contados; isso conta a menos, a favor do cliente, até o módulo DBSC expor a chave da sessão ao log de decisão.
- Um aparelho que usa uma rota só com mTLS e uma rota DPoP conta duas vezes (duas chaves).
- A raiz de emissão de produção ainda não existe: gerá-la num KMS, publicar a chave pública e embuti-la no build de release estão pendentes.
- O lado da Possessio (registro, emissão, endpoints de feed e de relatório, BK-LC33, BK-LC34) fica fora deste repositório.
