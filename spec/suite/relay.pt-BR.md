# `possessio-relay`: segundo salto entre a borda e cada aplicação legada

[English](relay.md) · **Português (Brasil)**

> Rascunho 0.1.0 · implementado em `go/relay`, `go/cmd/possessio-relay`, `bh` e `hq` em `go/server/assertion.go` e `go/gate/gate.go`, `CheckBinding` em `go/pcontext`; implantado por `deploy/container/apps.sh` e `wizard.sh`. Parte do contexto inforjável (BK-X10..X15) e de [edge-vulnerability-response.pt-BR.md](edge-vulnerability-response.pt-BR.md).

## 1. Por quê

A borda (Envoy, C++) interpreta todo pedido que vem da internet. Uma falha nova nela aparece antes de alguém escrever uma detecção para ela. Atualizar rápido (a vigia de avisos do Envoy, BK-EX61..EX66) encurta essa janela, mas não a fecha. Isolar a rede também não basta: quando o atacante *é* a borda, "só a borda alcança a aplicação" deixa o atacante entrar.

O relay é um processo pequeno em Go na frente de cada aplicação legada. Ele só repassa o pedido que traz um `Possessio-Context` assinado pelo gate e preso àquele pedido: método, caminho, query, corpo, janela de no máximo 30 s e `jti` de uso único. A chave privada fica só no gate (KMS ou HSM em produção). O relay tem a pública. A borda não tem nenhuma das duas. Quem toma a borda ganha a posição dela na rede e nada com que assinar.

O estudo de laboratório que levou a este desenho, com os ataques e os números, está em `lab-dvwa/falhas-2026/segundo-salto/SEGUNDO-SALTO.md` (fora deste repositório).

## 2. Fluxo

```mermaid
sequenceDiagram
    participant c as Cliente
    participant e as Envoy (borda)
    participant g as Gate
    participant r as possessio-relay
    participant a as Aplicação legada
    c->>e: pedido
    e->>g: ext_authz (cabeçalhos e corpo até 64 KiB)
    g-->>e: allow + Possessio-Context (htm, htu, bh, hq, jti, exp)
    e->>r: pedido + Possessio-Context (rede interna relay)
    r->>r: assinatura, iss, aud, tempo, htm, htu, jti, checks, hq, bh
    r->>a: pedido sem Possessio-Context (rede legacy)
    a-->>c: resposta
```

## 3. Requisitos (`BK-RY`)

### 3.1 A marca

| ID | Requisito |
|---|---|
| BK-RY10 | O gate acrescenta `bh` ao contexto: SHA-256 do corpo que viu, em base64url sem padding, só quando viu o corpo inteiro (`BodySeen`) ou quando o pedido não tem corpo (sem `transfer-encoding`, `content-length` ausente ou `0`). Corpo visto pela metade fica sem `bh`. |
| BK-RY11 | O gate acrescenta `hq`: SHA-256 da query crua depois do `?`, como chegou, em base64url sem padding; sempre, também para query vazia. O `htu` não inclui a query (BK-X10); é o `hq` que a prende. |
| BK-RY12 | `pcontext.CheckBinding` recusa com `HQ` quando `hq` falta ou difere da query crua que chegou, e com `BH` quando `bh` falta, o corpo não coube no limite (64 KiB, o `with_request_body` da borda) ou o hash difere. Contexto de um gate sem esses claims é recusado. |
| BK-RY13 | O relay confere com `pcontext.Verifier` (assinatura, `typ`, `iss`, `aud` = nome da aplicação, vida ≤ 30 s com 5 s de tolerância, `htm`, `htu` = origem pública + caminho, `jti` uma vez) e depois exige `checks` = `passed` e o vínculo. O `jti` é gasto antes do vínculo: uma marca tentada com corpo trocado não serve para outra tentativa. |
| BK-RY14 | O relay tira a marca, em qualquer grafia que um servidor leria como o mesmo cabeçalho (maiúsculas, `_` no lugar de `-`), antes de repassar, nos dois modos. Duas marcas são `MULTIPLE`. A aplicação nunca a vê. |
| BK-RY15 | Os cabeçalhos simples de identidade que o gate pode escrever (BK-X14: `X-Possessio-User`, `-Device`, `-Mode`, `-Checks`), quando acompanham a marca, vêm cada um uma vez, em uma grafia só, e iguais à claim da marca (`sub`, `device_id`, `mode`, `checks`); senão o motivo é `IDENTITY`. Cabeçalho de identidade com outro nome não é coberto: a aplicação que lê o usuário de outro cabeçalho confia na borda. |

### 3.2 Modos

| ID | Requisito |
|---|---|
| BK-RY20 | Dois modos. `observe` repassa tudo e registra o que o `block` recusaria. `block` recusa com 403, sem o motivo na resposta, e fecha a conexão; corpo acima do limite (`-body-limit`, o limite da aplicação, BK-UL01) recebe 413, como nas outras camadas. |
| BK-RY21 | Em `observe` o relay mantém um arquivo de observação (0600, gravado por temporário e rename a cada 10 s e ao parar): identidade da aplicação (audiência, emissor, origem), primeira e última vez, pedidos que passariam e a contagem por motivo de recusa. É lido com o parser estrito; arquivo de outra aplicação recomeça a contagem. |
| BK-RY22 | Uma linha JSON por recusa ou recusa que haveria: hora, modo, resultado, motivo, método, caminho (sem query, corpo nem marca), id do pedido, par. |
| BK-RY23 | O `block` só sobe quando o arquivo de observação é da mesma aplicação, tem pelo menos um pedido que passou (a marca do gate chega e confere: chave, origem ou audiência erradas cortariam a aplicação inteira), cobre pelo menos `-min-observe` (padrão 24 h, nunca menos de 1 h) e a última passagem tem no máximo 30 dias. `possessio-relay check` diz o mesmo com saída 0 ou 3. `-accept-unobserved "<motivo>"` passa por cima de propósito e registra o motivo a cada início. |

### 3.3 Implantação

| ID | Requisito |
|---|---|
| BK-RY30 | `POSSESSIO_APP_n_RELAY` no `apps.env`: `observe` (padrão), `block` ou `off`. Para cada aplicação com relay, `apps.sh render` aponta o cluster da borda para `relay-<nome>:8080` (HTTP/1.1 na rede interna) e escreve `compose.relay.yaml` com um serviço `relay-<nome>`; o `start.sh` soma esse arquivo quando ele existe. O instalador escreve `RELAY=observe` para cada aplicação. O relay vai na imagem do gate (mesma assinatura e digest) como `/possessio-relay`. |
| BK-RY31 | `block` exige a rota em `enforce`. Em `monitor` e `off` o gate assina marcas com `checks: failed` para qualquer pedido, e quem consegue chamar o gate pela borda ganha uma; o relay em `block` as recusa. |
| BK-RY32 | Redes: `relay` é interna (só borda e relays); o relay também está em `legacy`, a saída dele para as aplicações; nunca em `edge`, `core` ou `kms`. Borda e relay saem do servidor pelo mesmo endereço, então a cerca (`possessio-fence`) e a trava de entrada do Shirudo no servidor legado não os distinguem: `apps.sh relay-lock on` (Docker, cadeia `DOCKER-USER`) derruba conexão nova que sai da rede `public` da borda, e só o relay alcança as aplicações. É recusado enquanto alguma aplicação tiver `RELAY=off`. No servidor legado, a origem permitida da cerca e o `edge` do perfil do Shirudo continuam sendo o endereço do servidor da proteção. |
| BK-RY33 | O relay lê só o JWKS público do gate (`possessio-gate jwks`, por `start.sh --gate-jwks`, em `/etc/possessio/relay/gate-jwks.json`), relido a cada 5 minutos. Nenhuma chave que assina chega ao relay nem à borda. |
| BK-RY40 | O relay roda como 65532, raiz só leitura, sem capability, `no-new-privileges`, com seccomp próprio (`possessio-relay.json`: a lista do WAF mais `fchmod`, `renameat`, `renameat2`, `unlinkat` do arquivo de observação; socket só `AF_INET`/`AF_INET6` stream ou datagrama) e AppArmor próprio (sem exec; escreve só `/var/lib/possessio-relay/*`, a única exceção que o `check-edge-sandbox.sh` concede, e só a este perfil). Fala só HTTP/1.1 com a aplicação, sem o proxy do ambiente; com `https`, confere o nome, TLS 1.2 ou mais. |

## 4. Ameaças (`ST-771..ST-776`)

| ID | Ameaça | Tratamento | Regras | Residual |
|---|---|---|---|---|
| ST-771 | Quem controla a borda (falha nova no Envoy) manda pedidos direto à aplicação legada | A aplicação só é alcançável pelo relay (redes, relay-lock, cerca/Shirudo no servidor legado); o relay exige uma marca que a borda não assina | BK-RY13, BK-RY32, BK-RY33 | Baixo |
| ST-772 | A borda controlada reaproveita ou adapta uma marca que viu: reenvio, outro método, outro caminho, query ou corpo trocados, marca velha, outro usuário no cabeçalho de identidade | `jti` uma vez, `htm`, `htu`, `hq`, `bh`, vida de 30 s; cabeçalhos de identidade iguais às claims da marca | BK-RY10..RY13, BK-RY15 | Médio: um pedido legítimo retido ainda passa uma vez, e com outra query ou outro corpo: a prova DPoP cobre só método e caminho, e quem diz ao gate qual é a query e o corpo é a borda, então o gate assina o que ela mostra. Uma prova viva compra um pedido, no mesmo método e caminho. A borda continua na base de confiança para conteúdo, disponibilidade e sigilo dos pedidos em trânsito |
| ST-773 | A borda controlada pede ao gate uma marca para um pedido que ela monta | O gate só assina `checks: passed` depois da prova de posse do cliente; o relay em `block` recusa `checks: failed`; `block` exige `enforce` | BK-RY13, BK-RY31 | Médio enquanto uma rota fica em `monitor` ou `off` (lá o relay só observa) |
| ST-774 | O `block` é ligado com chave, origem ou audiência erradas e corta a aplicação | Block só com observação registrada que viu passagens; `check` antes do `apply`; volta para `observe` | BK-RY21, BK-RY23 | Baixo |
| ST-775 | A marca chega à aplicação e é reaproveitada por ela ou vaza nos logs dela | Tirada em toda grafia antes de repassar | BK-RY14 | Baixo |
| ST-776 | O próprio relay é explorado | Processo Go pequeno, `net/http` padrão, sem chave que assina, seccomp e AppArmor próprios, sem exec, sem rota para `edge`, `core` ou `kms` | BK-RY33, BK-RY40 | Baixo: o relay explorado alcança a aplicação dele; exige uma segunda falha, independente da da borda |

Fora do escopo: corpo acima de 64 KiB numa rota em `block` é recusado (o gate não o viu inteiro); WebSocket e corpo em fluxo não são cobertos por uma marca por pedido.

## 5. Testes

`go test ./relay ./pcontext ./gate ./cmd/possessio-relay ./cmd/possessio-gate` e `deploy/container/test/installer.test.sh`, `deploy/hardening/test/check-edge-sandbox.test.sh`:

1. RY-T01: os 7 pedidos normais do lab (GET, query UTF-8, formulário, JSON, PUT, DELETE, cookie) passam em `block`; a aplicação recebe Host, `X-Forwarded-For` e cookie como vieram e nunca a marca (BK-RY13, BK-RY14).
2. RY-T02: em `block`, recusados com o motivo no log e não na resposta: sem marca, marca gasta, outro método, outro caminho, query trocada, corpo trocado, `checks: failed`, gate sem `bh`/`hq`, corpo não visto inteiro, outra audiência, marca assinada por outra chave (BK-RY12, BK-RY13, BK-RY20, BK-RY22; ST-771..ST-773).
3. RY-T03: marca de 36 s e marca do futuro são recusadas (BK-RY13).
4. RY-T04: segunda marca em outra grafia é `MULTIPLE`; grafia alternativa sozinha é conferida e tirada (BK-RY14; ST-775).
5. RY-T05: corpo acima de 64 KiB é recusado com 413 em `block` e repassado inteiro em `observe`; com `-body-limit` de 256 KiB, 256 KiB passa e 256 KiB+1 recebe 413 (BK-RY12, BK-RY20, BK-UL01).
6. RY-T06: `observe` repassa tudo, tira a marca e registra passagens e motivos no arquivo (BK-RY20, BK-RY21).
7. RY-T07 e RY-T10: `block` recusado para outra aplicação, sem passagem, observação curta ou velha; `serve -mode block` sai com 3 sem ela; `-min-observe` abaixo de 1 h é erro de uso (BK-RY23; ST-774).
8. RY-T08: tabela do `CheckBinding` (BK-RY12). RY-T09: o gate emite `bh` e `hq` como dizem BK-RY10 e BK-RY11, e nenhum `bh` para corpo visto pela metade, declarado e não enviado, ou chunked e não visto.
9. RY-T11: `possessio-gate jwks` imprime só a chave pública (BK-RY33).
10. Shell: `apps.sh` aponta a borda só para os relays, mantém o Host fixo, escreve um relay endurecido por aplicação nas redes `relay` e `legacy` sem chave, recusa `block` fora de `enforce` e valores desconhecidos, apaga o arquivo dos relays quando todos estão em off; `relay-lock status` monta a regra do `DOCKER-USER` para a bridge `public`; o instalador escreve `RELAY=observe` (BK-RY30..RY32). `check-edge-sandbox.sh` aceita os perfis do relay e recusa o diretório de observação em outro perfil ou com `**` (BK-RY40).
11. RY-T12: com marca válida, cabeçalho de identidade trocado, repetido, vazio ou em outra grafia é recusado em `block` e registrado em `observe`; os valores da própria marca passam (BK-RY15; ST-772).

Não provado aqui: AppArmor e a regra do `DOCKER-USER` num Linux de verdade (o Mac não tem nenhum dos dois); o relay dentro do perfil de produção em Compose com certificados SPIFFE.
