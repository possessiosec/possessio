# Negação de serviço na camada 7: limites na frente do backend legado

[English](l7-dos.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-29 · decisão [S-0029](adr/S-0029-l7-dos.pt-BR.md) (**aceita** em 2026-11-29). Código em `go/l7` e `go/cmd/possessio-l7`; chave do gate em `go/gate`; referência em `deploy/envoy/envoy.yaml`; laboratório de carga em `deploy/lab/l7`.

## 1. Por quê

Toda requisição que chega ao backend legado pagou pelo WAF, pelo gate e muitas vezes pelo guard, e o backend tem poucos workers. Sem limites, um cliente ocupa o WAF, algumas centenas de requisições lentas seguram todos os workers do backend, e o próprio Envoy pode ficar sem memória. Esta spec põe recusas baratas, baldes de fichas e tetos no Envoy, na frente de tudo o que custa, sem cache e sem armazenamento compartilhado de contadores, e um perfil `paranoia` que só aperta.

## 2. Quem faz o quê (`BK-L7-0x`)

| Camada | Cuida de | Parte da Possessio |
|---|---|---|
| CDN, F5 Distributed Cloud, anti-DDoS da nuvem | Inundação L3/L4, reflexão, inundação HTTP acima do que um site aguenta, gestão de bots, limite de conexões por origem, geografia | nenhuma: espera os itens da BK-L7-02 |
| Envoy (esta spec) | Baldes por endereço, por aparelho e por rota, recusas baratas, tetos, sobrecarga | tudo o que vem abaixo |
| Gate, WAF, guard | Identidade, posse, assinaturas, contratos | a chave do aparelho validado para o balde depois do gate |
| Backend legado | Regras de negócio | nada novo |

| ID | Regra |
|---|---|
| BK-L7-01 | DDoS volumétrico (L3/L4, inundação HTTP de um tamanho que nenhum site sozinho absorve) é tratado pela borda na frente: CDN, F5 Distributed Cloud, anti-DDoS da nuvem ou equivalente. A Possessio não limpa tráfego e não promete isso. |
| BK-L7-02 | O que a Possessio espera dessa borda: (a) o endereço do cliente escrito só pela borda: o Envoy confia exatamente no número de saltos que a borda acrescenta (`xff_num_trusted_hops`) e o listener aceita conexões só das faixas da borda ou por mTLS vindo dela; com o próprio Envoy como borda TLS, o par TCP é o endereço (`use_remote_address`, a referência); (b) o certificado do aparelho só de uma sessão TLS que termina no Envoy (passagem TCP na borda), ou de um cabeçalho da borda transformado em XFCC só num salto autenticado (mTLS borda→Envoy); nunca de um salto não autenticado (BK-E11); (c) limite de conexões por origem e proteção contra cliente lento em escala; (d) 429 e 503 com `Retry-After` repassados ao cliente sem mudança; (e) os próprios limites e a gestão de bots na frente, dimensionados acima dos da Possessio. |
| BK-L7-03 | O Envoy não tem limite de conexões por origem; esse limite é da borda (BK-L7-02 c). O Envoy limita conexões por listener e no total (BK-L7-33). |
| BK-L7-04 | Nada aqui é cache: todo contador é um balde de fichas dentro de um Envoy, que some quando ele reinicia. Um serviço global de rate limit é opcional e fica fora da referência (§6). |

## 3. Ordem e recusas baratas (`BK-L7-1x`)

```mermaid
flowchart LR
    c["Cliente"] --> h["Limites do HCM<br/>cabeçalhos, timeouts, HTTP/2,<br/>overload manager"]
    h --> r["405 método<br/>413 corpo declarado"]
    r --> l["Baldes: endereço, certificado,<br/>classe da rota, piso do listener<br/>(normal + paranoia)"]
    l --> d["consulta do deceive<br/>(S-0027)"]
    d --> w["possessio-waf"]
    w --> g["possessio-gate"]
    g --> v["Balde por aparelho validado<br/>(normal + paranoia)"]
    v --> b[("Legado<br/>breakers")]
```

| ID | Regra |
|---|---|
| BK-L7-10 | Ordem dos filtros HTTP em todo listener com os limites: `possessio.l7.identity`, `possessio.l7.limit`, `possessio.l7.limit_paranoia`, [a consulta do deceive], `ext_proc` (WAF), `ext_authz` (gate), `possessio.l7.device_limit`, `possessio.l7.device_limit_paranoia`, router. A consulta do deceive, quando existe, vem imediatamente antes do WAF (S-0027, emendada: os filtros baratos vêm antes da consulta). O `go/l7` confere em toda configuração de referência. |
| BK-L7-11 | O connection manager recusa antes de qualquer filtro: cabeçalhos acima de 32 KiB ou de 100 cabeçalhos; cabeçalhos não completos em 5 s (`request_headers_timeout`, slowloris); stream ocioso por 15 s; requisição não completa em 30 s; conexão ociosa por 60 s; mais de 1000 requisições por conexão. Cabeçalhos com sublinhado são descartados, porque alguns backends leem `a_b` e `a-b` como o mesmo nome. |
| BK-L7-12 | HTTP/2: no máximo 100 streams simultâneos por conexão, janela de 64 KiB por stream e 1 MiB por conexão, limites de inundação de quadros de saída, de controle, vazios, de prioridade e de window update; resets prematuros (rapid reset) fecham a conexão depois de 100 streams resetados com menos de 1 s de vida (runtime `overload.premature_reset_*`). |
| BK-L7-13 | Métodos fora de `GET HEAD POST PUT PATCH DELETE OPTIONS` recebem 405, e corpo declarado acima de 64 KiB (o limite de corpo do WAF, BK-WAF15) recebe 413, como respostas diretas antes da consulta do deceive, do WAF e do gate; nada chega ao backend. Corpo sem `content-length` (chunked) ou em HTTP/2 encontra o mesmo limite no buffer: o `per_connection_buffer_limit_bytes` do listener da borda é 65536, porque o Envoy limita o corpo que um filtro segura inteiro (o WAF, o gate) por esse buffer, não por `per_request_buffer_limit_bytes`; acima dele a resposta também é 413. Medido no Envoy 1.36.13: 65 536 bytes passam e 65 537 recebem 413, em HTTP/1.1 com e sem `content-length` e em HTTP/2. Com o WAF ligado, corpos maiores custam mais ao WAF (ST-1097). |
| BK-L7-14 | Caminhos desconhecidos continuam passando pelo gate, porque o classificador do deceive conta esses caminhos (S-0013); eles recebem o balde por endereço apertado da classe `unknown`. Recusar com 404 no Envoy exige a lista de rotas declaradas, que o adaptador de gateway gera (§7). |
| BK-L7-15 | A busca do gate por tokens fora do `Authorization` roda antes de qualquer credencial ser verificada, então o custo tem dois limites por pedido: bytes lidos e decodificados (768 KiB) e passos dos laços (3 milhões, de 2 a 3 ns cada). Acima de um deles, o pedido é recusado (`request.TOO_LARGE_TO_INSPECT`). |
| BK-L7-16 | Uma busca que passa de 131.072 passos precisa de uma vaga; há uma vaga para cada dois processadores, ao menos uma. Sem vaga em 100 ms o pedido recebe 503 `unavailable.BUSY`, em todo modo: o que não foi lido não passa. Pedidos comuns (cabeçalhos, cookie de 4 KB, corpo de 8 KB) nunca entram na fila. |

## 4. Baldes e o perfil `paranoia` (`BK-L7-2x`)

| ID | Regra |
|---|---|
| BK-L7-20 | A postura é `normal` ou `paranoia`, só do bundle assinado (S-0018, BK-O10), lida como uma das duas palavras exatas. Nenhuma requisição, cabeçalho ou campo do cliente a escolhe. |
| BK-L7-21 | `paranoia` só aperta: em todo balde e todo breaker o valor dela é no máximo o normal. O `go/l7` se recusa a gerar, ou a escrever a camada de runtime, para um perfil que quebre isso, e diz qual campo. |
| BK-L7-22 | O Envoy sempre aplica os filtros normais (chave de runtime `possessio.l7.normal`, padrão 100 %, nunca escrita pela Possessio). A camada da postura (`possessio-l7 runtime`, uma camada de runtime em disco trocada de forma atômica em `<raiz>/current`) escreve só `possessio.l7.paranoia` (0 ou 100) e, em `paranoia`, os breakers do backend baixados (`circuit_breakers.backend.default.*`); uma camada com qualquer outra chave é recusada. Não há camada de runtime de admin, então uma chamada local ao admin não consegue afrouxar um limite. A pasta de runtime precisa existir antes de o Envoy subir: o instalador a cria com dono o escritor (o sync do gate ou o `possessio-l7 runtime`), grupo compartilhado com o Envoy (gid padrão 1729, nome `possessio-l7`) e modo 2750 (setgid), e escreve a camada `normal`. As pastas da camada são 0750 e os arquivos 0640 qualquer que seja a umask, toda entrada fica com o grupo da raiz (ou do `-group`), os arquivos são escritos com nome temporário e renomeados; o Envoy, outro usuário, lê pelo grupo. |
| BK-L7-23 | Chaves: endereço do cliente (`remote_address`, confiável pela BK-L7-02 a); certificado: SHA-256 do certificado que o Envoy validou no handshake, no cabeçalho interno `possessio-l7-cert`, que o filtro de identidade tira da requisição antes e a configuração de rotas tira antes do backend; classe da rota `sensitive` ou `unknown`, por endereço; aparelho validado depois do gate (BK-L7-24). A chave DPoP não verificada nunca é chave (ST-293). |
| BK-L7-24 | Depois do gate, a chave é o que o gate validou: o aparelho cadastrado (`device:<id>`), senão a chave de uma prova DPoP verificada (`jkt:<thumbprint>`), senão um certificado conferido (`x5t:<hash>`). O gate devolve como metadado dinâmico `possessio-device`, só no allow e só quando nenhuma checagem falhou; metadado dinâmico nunca chega ao backend. |
| BK-L7-25 | Valores de referência por instância do Envoy (reposição por segundo / rajada): ver a tabela abaixo. São um ponto de partida medido no laboratório (§8); cada instalação dimensiona pelo próprio tráfego, mantém a paranoia igual ou abaixo do normal e lembra que N instâncias admitem N vezes cada valor. |
| BK-L7-26 | Cada descritor curinga guarda no máximo 20 000 chaves (LRU). Uma chave despejada começa um balde novo; o piso do listener continua valendo (ST-298). |
| BK-L7-27 | Um 429 leva `Retry-After: 1` e `{"error":"rate_limited"}`; um 503 dos breakers ou do overload manager leva `Retry-After: 5` e `{"error":"temporarily_unavailable","reason":"unavailable.OVERLOAD"}`; todo outro 503 e todo 504 ganham `Retry-After: 5` só se não tiverem (o 503 do próprio gate mantém cabeçalho e corpo, BK-X21). Na borda de referência e na de produção, o filtro do WAF e o do gate respondem 503, e não o 500 e o 403 padrão do Envoy, quando a chamada falha (`status_on_error`): com o gate parado, um 403 seria lido pelo app como credencial inválida. |
| BK-L7-28 | Os limites são gerados pelo `go/l7` nos blocos marcados `# possessio-l7:begin NOME` … `end NOME` de cada YAML do Envoy (`possessio-l7 render -write`); um teste recusa edição à mão, bloco faltando, ordem errada, classe de rota desconhecida e camada de runtime de admin. |
| BK-L7-29 | As rotas declaram a classe com a linha gerada `rate_limits: [ … descriptor_value: sensitive|unknown … ]` dentro de `route:`. Rota sem classe recebe só os baldes de endereço, certificado e aparelho. |

| Balde (por segundo / rajada) | `normal` | `paranoia` |
|---|---|---|
| Piso do listener (toda requisição) | 4000 / 8000 | 2000 / 4000 |
| Por endereço do cliente | 100 / 200 | 30 / 60 |
| Por certificado do aparelho (antes do gate) | 20 / 40 | 10 / 20 |
| Por endereço, classe `sensitive` (`/auth/`) | 5 / 10 | 1 / 3 |
| Por endereço, classe `unknown` (pega-tudo) | 2 / 20 | 1 / 10 |
| Por aparelho validado (depois do gate) | 20 / 40 | 10 / 20 |
| Breakers do legado: conexões, pendentes, requisições, retries | 1024, 256, 1024, 3 | 512, 64, 512, 0 |

## 5. Tetos e sobrecarga (`BK-L7-3x`)

| ID | Regra |
|---|---|
| BK-L7-30 | O cluster do legado tem circuit breakers (tabela acima). O estouro é 503 com `Retry-After` na hora; uma requisição espera na fila no máximo o `stream_idle_timeout` (15 s), e então recebe 504 com `Retry-After`. |
| BK-L7-31 | Toda requisição esperando o backend mantém aberto o seu stream de `ext_proc` com o WAF (medido: streams do WAF = ativos + pendentes do backend). Por isso o breaker do cluster do WAF é 2 × (requisições + pendentes do backend) = 2560 requisições e 256 pendentes, e o WAF nunca dispara antes do teto do backend. |
| BK-L7-32 | Overload manager por Envoy: heap fixo de 1 GiB; devolve memória a 90 %; timers ociosos encolhidos até 25 % entre 80 % e 95 %; reset dos streams que mais seguram memória entre 90 % e 98 %; sem keep-alive a 92 %; requisições novas recusadas (503 com `Retry-After`) a 95 %; nenhuma conexão TCP nova a 98 %. |
| BK-L7-33 | No máximo 50 000 conexões de entrada por Envoy (`global_downstream_max_connections`) e 20 000 no listener da borda (runtime `envoy.resource_limits.listener.edge.connection_limit`); o listener de saúde ignora o limite global. Buffers de leitura de 64 KiB por conexão com o cliente (o limite de corpo padrão, BK-L7-13; o maior limite de aplicação quando há um, BK-UL01) e de 32 KiB por conexão com o backend. |
| BK-L7-34 | O filtro de concorrência adaptativa do Envoy não está ligado (variante B da S-0029); ele é medido no laboratório antes de qualquer uso. |

## 6. Rate limit global (`BK-L7-4x`)

| ID | Regra |
|---|---|
| BK-L7-40 | A referência não tem serviço global de rate limit. Uma instalação que precise de limite exato entre Envoys pode acrescentar um (envoyproxy/ratelimit com o armazenamento de contadores dele) numa ADR própria: ele falha aberto por desenho, então os baldes locais desta spec ficam como piso. |
| BK-L7-41 | O piso do listener é dimensionado igual ou abaixo do que o WAF e o gate atrás de um Envoy conseguem processar (no laboratório, uma CPU de WAF atendeu cerca de 450 GET pequenos por segundo). Acima disso o WAF responde 503/504 e o piso deixa de protegê-lo. |

## 7. Adaptadores de gateway (`BK-L7-5x`)

Os adaptadores do `edge render` (nginx, Kong, F5 XC, S-0023) estão em `feat/gateway-adapters` e não nesta base. Até o merge, os equivalentes são:

| ID | Regra |
|---|---|
| BK-L7-50 | nginx: `limit_req_zone $binary_remote_addr` (endereço) e `$ssl_client_fingerprint` (certificado, só com TLS terminando no nginx) com `limit_req … burst= nodelay`, `limit_req_status 429`; `limit_conn` por endereço; `client_header_timeout 5s`, `client_body_timeout`, `keepalive_timeout 60s`, `keepalive_requests 1000`, `large_client_header_buffers`, `client_max_body_size 64k`, `underscores_in_headers off`, `http2_max_concurrent_streams 100`; `max_conns` por upstream e fila exigem nginx Plus, então a lacuna do OSS fica documentada; o balde por aparelho depois do gate precisa da chave do gate num cabeçalho de resposta do `auth_request` (`auth_request_set`). |
| BK-L7-51 | Kong: `rate-limiting` com `policy: local` por IP e por cabeçalho (a chave do gate), `request-size-limiting` em 64 KiB; `healthchecks` no upstream e nenhum armazenamento global de contadores, como na §6. |
| BK-L7-52 | F5 Distributed Cloud: rate limiter por identificador de usuário (IP, impressão TLS, cabeçalho), mitigação de DDoS lento (timeout de cabeçalhos), service policy para métodos e tamanho, e a proteção L3/L4 dele como a borda da BK-L7-01. |
| BK-L7-53 | Quando a S-0023 entrar, o `edge render` ganha os mesmos perfis do `go/l7` e a checagem de deriva passa a cobrir as saídas dele. |

## 8. Testes (`BK-L7-6x`)

| ID | Regra |
|---|---|
| BK-L7-60 | `go test ./l7/ ./gate/ ./cmd/possessio-l7lab/`: perfis, paranoia só aperta, palavras da postura, camada de runtime e a troca atômica, render, a checagem de deriva com as mutações, a chave do gate só de identidade validada. |
| BK-L7-61 | `deploy/lab/l7/validate.sh`: `envoy --mode validate` (Envoy 1.36.13) da referência, do fixture da S-0027 e da configuração do laboratório. |
| BK-L7-62 | `deploy/lab/l7/run.sh`: um teste de carga pequeno em contêineres descartáveis `pb-lab-l7-*` com teto de CPU e memória (Envoy, o `possessio-waf` real em `enforce`, um stub de ext_authz no lugar do gate, um backend legado lento), removidos ao sair. Mostra 429 por endereço, por classe e por aparelho, 503 com `Retry-After` no teto do backend, que um cabeçalho de certificado forjado não faz nada, as recusas 405/413/slowloris, e que a `paranoia` aperta e o `normal` volta sem reiniciar o Envoy. Resultados em `deploy/lab/l7/results/`. |
| BK-L7-63 | A comparação com e sem Possessio (legado direto, Possessio `normal`, Possessio `paranoia`, com tráfego legítimo em paralelo) é a etapa `dos` do laboratório (§9). |
| BK-L7-64 | A borda de produção em Compose (`deploy/hardening/mtls/envoy-production.yaml`, o modelo do `apps.sh`) carrega os blocos `hcm` e `early-routes` da referência com a sua própria indentação, `normalize_path`, `merge_slashes: false`, `path_with_escaped_slashes_action: KEEP_UNCHANGED` e o corpo do pedido para o gate até o limite do WAF; o `apps.sh` põe `early-routes` na frente das rotas de cada aplicação; nenhum host virtual aceita qualquer `Host` (`go test ./l7/`, `TestProductionEdgeCarriesTheReferenceBlocks`; `deploy/container/test/installer.test.sh`) (ST-745). |
| BK-L7-65 | O bloco `early-routes` começa com um 400 para byte de controle no `:path` (`ControlBytePathRegex`, RE2, casamento inteiro): no caminho, todo controle C0 e DEL, cru ou `%XX`, atrás de qualquer cadeia de `%25` e como `%u00XX`; na query, os mesmos sem TAB, LF e CR. É um `direct_response` com WAF e gate desligados na rota, antes das recusas de método e tamanho, então vale em qualquer modo do WAF e com o filtro do WAF removido do listener (BK-WAF67, ST-769). Com o filtro do WAF removido, byte de controle cujo `%` e dígitos também vêm codificados (`%25%30%30`) passa pela rota; só o WAF o decodifica. Todo :path que a rota recusa o WAF também recusa (`go test ./l7/`, `TestControlByteEdgeIsInsideTheWAF`); a referência, o modelo de produção, o lab e o fixture da S-0027 o carregam primeiro (`TestEdgesRefuseControlBytesFirst`), e o `apps.sh` o põe na frente de cada aplicação (`installer.test.sh`). |
| BK-L7-66 | Os limites recusam em todo modo: `monitor` e o WAF em `detect` não os desligam, e o gate não tem limite próprio além destes baldes. A tela "Limites de tráfego" da console diz isso em palavras simples, com o valor por endereço da postura em vigor, e mostra quantos pedidos os baldes recusaram, os endereços mais recusados e o período coberto. Ela lê a linha de acesso da borda (sem caminho nem cabeçalho) na cópia que o `support-spool.sh` faz a cada 5 minutos, de no máximo 4 MiB, e só conta um 429 com a marca `RL` do Envoy: o 429 da aplicação ou de um desafio não entra. Nenhuma linha é gravada por recusa além da linha de acesso que já existia, e o fail2ban continua sem olhar 429 (`TestL7ViewShowsWhatWasLimited`). |

## 9. Resultados do laboratório

Ver [deploy/lab/l7/README.pt-BR.md](../../deploy/lab/l7/README.pt-BR.md) para os números da última rodada e como reproduzir.

## 10. Limite de corpo por aplicação (`BK-UL`)

O limite de corpo é um número por aplicação protegida, ajustado na tela "Aplicações protegidas" da console e escrito no `apps.env` como `POSSESSIO_APP_n_BODY_LIMIT` (bytes, inclusive). O `apps.sh apply` leva o mesmo número a todas as camadas, então um corpo acima dele recebe 413 em qualquer camada que o recuse. O pacote `go/bodylimit` guarda a faixa, a leitura e os números de custo que a console, o gate e o WAF usam em comum.

| ID | Regra |
|---|---|
| BK-UL01 | Cada aplicação tem um limite de corpo, 64 KiB por padrão. O `apps.sh` o escreve assim. O host virtual da aplicação guarda o corpo até ele (`per_request_buffer_limit_bytes`). A rota antecipada dele responde 413 a um `content-length` acima do limite. Quando alguma aplicação passa do padrão, todo host virtual manda ao gate o corpo inteiro até o próprio limite (`ExtAuthzPerRoute.check_settings.with_request_body`, sem corpo parcial), e o corpo acima do limite recebe 413 na borda. A rota do gate ganha `bodyLimit`. O relay ganha `-body-limit`. O buffer do ouvinte da borda fica no maior limite entre as aplicações. Aplicação sem a chave sai idêntica, byte a byte, ao que saía antes. |
| BK-UL02 | O limite são bytes em decimal, de 1024 a 1048576 (1 MiB), sem sinal, sem unidade e sem zero à esquerda. A console, o `apps.sh` e a configuração do gate recusam qualquer outro valor, e a mensagem mostra a faixa. Por que 1 MiB: é o buffer padrão do Envoy por conexão, o WAF lê um multipart binário de 1 MiB em uns 30 ms (o prazo dele é 200 ms), e o saldo do gate em 1 MiB é quatro vezes o dimensionado para 256 KiB (BK-UL04). |
| BK-UL03 | Na rota com `bodyLimit`, o gate responde 413 `request.BODY_TOO_LARGE` em todo modo quando o corpo que chegou, ou qualquer `content-length`, passa do limite. A rota sem `bodyLimit` segue as regras do BK-L7-13. No mesmo processo, o adaptador pede ao gate o limite da rota para saber se viu o corpo inteiro. |
| BK-UL04 | O saldo de inspeção do gate (BK-L7-15) cresce com os bytes que chegaram, nunca com o limite: um saldo até 256 KiB e mais um a cada 256 KiB começados, no máximo quatro; o teto de texto do corpo que o gate lê (256 KiB) cresce do mesmo jeito, então um upload de 1 MiB no limite de 1 MiB é lido inteiro e passa. O trabalho permitido por byte recebido nunca passa do que um corpo de 64 KiB pode gastar. Os piores casos montados que estouram o saldo continuam recusados em 1 MiB, em uns 4 a 40 ms; um token escondido em base64 aninhado no fim de um corpo de 1 MiB é achado. |
| BK-UL05 | Os motores do WAF seguram corpos até o teto duro. O limite de cada pedido vem do metadado gRPC `x-possessio-body-limit`, que a borda põe em cada host virtual e o cliente não alcança. Valor ausente, malformado ou acima do teto vira 64 KiB (falha fechada). Acima do limite a resposta é 413 com a regra 18003. Trocar um limite não reinicia nenhum WAF. |
| BK-UL06 | O HTTP/2 corta o corpo guardado na janela do stream, não no buffer do host virtual (medido no Envoy 1.36). Por isso a janela do stream é o maior limite, e o número de streams por conexão cai até streams × janela ≤ 8 MiB: 32 streams em 256 KiB, 8 em 1 MiB, 100 no padrão. |
| BK-UL07 | Antes de o admin aplicar um limite, a console mostra em texto simples: o tempo do WAF para um corpo de texto e para um binário no limite, o fator do saldo do gate e o efeito na borda inteira (buffer do ouvinte, streams HTTP/2). Também avisa quando texto perto do limite recebe 504 (formulário ou JSON acima de uns 36 KiB, ST-1097, qualquer que seja o limite). Cada troca de limite vira uma linha própria `apps_body_limit` na trilha da console (aplicação, antes → depois). A console nunca escreve na borda: o admin roda `apps.sh apply`. |

Medido num Envoy 1.36 real com duas aplicações (64 KiB e 256 KiB), o WAF em `enforce` e em `monitor` e um upload multipart binário. No limite, o HTTP/1.1 com `content-length` e o HTTP/2 dão 200, e o backend e o gate veem todos os bytes. Em limite+1, o HTTP/1.1 com `content-length`, o HTTP/1.1 chunked e o HTTP/2 dão 413. O multipart chunked é 411 em `enforce` (regra 18032, sem mudança). Corpo sem `content-type` até o limite recebe 504: é o custo de texto do WAF (ST-1097), não o limite. Scripts: `deploy/lab/body-limit/`.

## 11. WebSocket e prazo de inatividade por aplicação (`BK-WS`)

Duas opções por aplicação protegida no `apps.env`, as duas desligadas por padrão: `POSSESSIO_APP_n_WEBSOCKET=on` deixa os clientes da aplicação abrirem WebSocket (socket.io, SignalR e afins), e `POSSESSIO_APP_n_IDLE_TIMEOUT` (segundos) dá às rotas dela um prazo maior de inatividade e de resposta, para long polling. Sem elas o `apps.sh` escreve a borda byte a byte como antes, e o Envoy recusa um pedido com `Upgrade` com 403 `upgrade_failed`. Ameaças ST-1300 a ST-1302 em [threat-model.pt-BR.md](threat-model.pt-BR.md).

| ID | Regra |
|---|---|
| BK-WS01 | `POSSESSIO_APP_n_WEBSOCKET` é `on` ou `off` (padrão `off`, não escrito). Com `on`, o upgrade é ligado só numa rota do host virtual dessa aplicação (`RouteAction.upgrade_configs`), nunca no gerenciador de conexões: as outras aplicações e as outras rotas da aplicação continuam respondendo 403 `upgrade_failed`. Um `apps.env` sem `on` e sem `IDLE_TIMEOUT` gera o mesmo `envoy.yaml`, byte a byte. |
| BK-WS02 | A rota de WebSocket casa só `GET` com `upgrade: websocket` (sem diferença de caixa) e sem `content-length` nem `transfer-encoding`, depois das rotas de recusa barata de BK-L7-1x (byte de controle 400, método 405, corpo declarado 413). Um `GET` com `Upgrade` e corpo vai para a rota normal, onde o upgrade não está ligado. O `CONNECT` estendido do HTTP/2 (RFC 8441) continua desligado (`allow_connect` não é posto, e `CONNECT` é 405): o navegador abre o WebSocket em HTTP/1.1. |
| BK-WS03 | O handshake passa pelo WAF e pelo gate como qualquer pedido da aplicação. Na rota de WebSocket o `ext_proc` do WAF não pede corpo (`request_body_mode: NONE`) e recebe o metadado gRPC `x-possessio-upgrade: websocket`, que o cliente não alcança; com ele o WAF decide nos cabeçalhos do pedido, e uma mensagem de corpo nesse stream é recusada com 503 (erro de configuração, falha fechada). Sem o metadado o WAF espera o corpo como antes. O `ext_authz` do gate confere os cabeçalhos do handshake (o Envoy não guarda corpo de WebSocket para ele). Depois do 101, os quadros não são inspecionados pelo WAF nem conferidos pelo gate: a aplicação valida as próprias mensagens. |
| BK-WS04 | Limites da rota de WebSocket: destino próprio `app_<nome>_ws` (o mesmo endereço) com disjuntores de 256 conexões e 256 pedidos, para que conexões longas nunca tomem o teto HTTP da aplicação (BK-L7-3x), e o excesso é 503 só para WebSocket novo; sem prazo de resposta (`timeout: 0s`), 60 s de inatividade (`idle_timeout`) e no máximo 1 h por conexão (`max_stream_duration`); handshakes de um endereço de cliente num balde de 10, reposto a um por segundo (a rota troca o balde normal por endereço por este; o perfil `paranoia` continua somando o dele). Os tetos do ouvinte e de sobrecarga de BK-L7-33 valem também para essas conexões. |
| BK-WS05 | `POSSESSIO_APP_n_IDLE_TIMEOUT` são segundos inteiros de 5 a 60, sem sinal, unidade nem zero à esquerda; 15 (o `stream_idle_timeout` do gerenciador de conexões e o prazo de rota do Envoy) é o padrão e não é escrito. Outro valor vira `timeout` e `idle_timeout` na rota da aplicação para o destino dela; `request_headers_timeout` (5 s) e `request_timeout` (30 s) ficam, então um cliente lento ainda precisa mandar o pedido a tempo. Por que 60: o relay corta o pedido em 60 s (`ReadTimeout` e `ResponseHeaderTimeout`), e um prazo maior na borda só mudaria o erro de lugar. A console e o `apps.sh` recusam outro valor com a faixa na mensagem. |
| BK-WS06 | O assistente de instalação pergunta, para cada aplicação, se ela usa WebSocket (padrão não) e escreve `POSSESSIO_APP_n_WEBSOCKET=on` só no sim. A console lê, mantém e muda as duas opções na tela "Aplicações protegidas"; cada troca é uma linha `apps_edge_option` na trilha de auditoria da console; o admin aplica com `apps.sh apply`. |
| BK-WS07 | Numa aplicação com WebSocket e com a guarda de saída (S-0038), a rota de WebSocket desliga a guarda (`ExtProcPerRoute` com `disabled: true` para `possessio.egress` e `possessio.egress_observe`), escrito pelo `apps.sh egress-edge` dentro da rota e tirado junto com a guarda. A rota é mais específica que o host virtual, então vence o que ele liga; as outras rotas da aplicação continuam com a guarda. Os quadros depois do 101 nunca passam pela guarda de saída, como já não passam pelo WAF nem pelo gate (ST-1300). O `apps.sh check` e o `egress-edge` dizem isso num aviso. |

Ameaças (risco depois da mitigação, na última coluna):

| ID | Ameaça | Mitigação | Regras | Residual |
| --- | --- | --- | --- | --- |
| ST-1300 | Um túnel WebSocket leva tráfego por fora do WAF e do gate: upgrade numa aplicação que não usa WebSocket, corpo contrabandeado num pedido com `Upgrade`, ou quadros mandados depois do handshake | Desligado por padrão e ligado por aplicação numa rota só; a rota aceita só `GET` sem corpo com `upgrade: websocket`; o handshake passa pelo WAF (cabeçalhos, metadado que o cliente não põe) e pelo gate; qualquer outro upgrade é 403 | BK-WS01..WS03, BK-WS07 | Médio: os quadros depois do 101 não são inspecionados (nem pela guarda de saída); a aplicação precisa validar as mensagens |
| ST-1301 | Conexões WebSocket longas esgotam a concorrência do backend da aplicação ou as conexões da borda | Destino próprio com 256 conexões, 60 s de inatividade, no máximo 1 h por conexão, handshakes por endereço 10 de uma vez e 1 por segundo, tetos do ouvinte e de sobrecarga | BK-WS04 | Baixo: muitos endereços ainda podem encher os 256 WebSockets de uma aplicação; o tráfego HTTP dela mantém o próprio teto |
| ST-1302 | Um prazo de inatividade maior deixa cliente lento segurar streams até a aplicação por mais tempo (slowloris do lado da resposta) | Só na aplicação que pede, no máximo 60 s; prazos de cabeçalho e de pedido iguais; baldes por endereço iguais | BK-WS05 | Baixo |
