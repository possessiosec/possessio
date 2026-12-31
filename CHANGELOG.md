# Changelog

Formato [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/), versionamento [semântico](https://semver.org/lang/pt-BR/).

## [Unreleased]

### Corrigido (arquivo legítimo com nome incomum, BK-PM50, BK-WAF74, BK-WAF75, ST-1423, branch `fix/positivo-arquivo-exato`)

- Uma imagem, fonte, áudio ou vídeo cujo nome tem `$` seguido de caracteres combinantes e parênteses era recusado pela regra 933180 do CRS e nunca era aprendido pelo modelo positivo. Agora o modelo aprende esse arquivo pelo caminho exato, visto por pelo menos 3 origens (um /64 de IPv6 conta como uma), sem liberar os caracteres em outros nomes. Depois de aprendido, a 933180 deixa de ler o caminho desse arquivo, só em `GET` ou `HEAD` sem query e sem corpo, e ele sai da conta de recusas falsas do WAF e do modelo; cookies, parâmetros, corpo e as outras regras seguem iguais.
- A avaliação do WAF também deixa de contar as recusas que esse arquivo teve antes de ser aprendido, quando a 933180 foi a única regra e a forma registrada prova que é o mesmo caminho. As 72 horas e os outros pisos não mudam.
- Conjunto de regras `possessio-8`: quem está em `monitor` recomeça a contagem da observação. Um modelo já aprendido continua válido e continua recusando o arquivo; para aceitá-lo é preciso aprender de novo, com o WAF em `monitor`, e o modelo novo observa por 72 horas.

### Corrigido (id do pedido na borda, BK-BAN42, branch `fix/borda-request-id`)

- A borda sempre gera o id do pedido e descarta o recebido, também no modo Cloudflare. A aplicação passa a receber o id da borda. Aplique gerando a borda de novo pelo instalador.

### Corrigido (corpo do socket.io lido pelo WAF, BK-WAF70, BK-WAF71, branch `fix/waf-engineio`)

- O WAF separa os pacotes do Engine.IO 4 e entrega às regras o JSON de cada um. Antes, o enquadramento era tomado por ataque e o polling legítimo era recusado. Um ataque em qualquer pacote ou anexo continua recusado. Conjunto de regras `possessio-7`: quem está em `monitor` recomeça a contagem da observação.
- Atenção a quem já tem modelo positivo: um modelo aprendido antes desta correção não tem a rota `POST /socket.io/`, e o polling segue como `unknown_route` (registrado em `observe`, recusado em `enforce`) até o modelo ser aprendido de novo nesta versão, com `POSSESSIO_POSITIVE=learn`. A rota não é aberta sem aprendizado, e o modelo novo observa por 72 horas.

### Corrigido (tipo de arquivo aprendido por pasta, BK-PM36..PM38, branch `fix/positivo-arquivos`)

- O modelo positivo aprende os tipos de arquivo de cada pasta e recusa (`unknown_file`) um tipo que ninguém pediu ali. Antes, um nome de arquivo qualquer numa pasta conhecida passava. A extensão usa o mesmo piso de origens das rotas. Depois da atualização, o julgamento de arquivos só liga quando os pedidos registrados por esta versão, sozinhos, chegam a 10.000, de 50 origens, com o modelo em `learn`. Até lá o resto do modelo segue valendo, e o aviso no log diz quanto falta (no SIEM, `waf.POSITIVE_NO_FILE_TYPES`). O modelo que passa a julgar arquivos observa por 72 horas antes de recusar, como qualquer modelo novo.

### Corrigido (parâmetros do socket.io no modelo positivo, BK-PM35, branch `fix/positivo-socketio`)

- Em `/socket.io/`, `sid`, `t` e `transport` são conferidos pelo formato do protocolo, e não pelos valores vistos. Antes, cada sessão nova podia ser recusada por um caractere que o aprendizado não tinha visto.

### Adicionado (métodos por aplicação, BK-WAF72, BK-WAF73, branch `feat/waf-metodos-por-app`)

- `POSSESSIO_APP_<n>_EXTRA_METHODS` libera `PUT`, `PATCH` e `DELETE` numa aplicação que os usa. As outras seguem com o conjunto padrão.

### Corrigido (cabeçalhos da Cloudflare no modelo positivo, BK-PM39, branch `fix/positivo-cloudflare`)

- Atrás da Cloudflare, os cabeçalhos que ela acrescenta não são julgados nem aprendidos. Com um túnel ou balanceador no meio (`proxies`), o operador declara `POSSESSIO_EDGE_PROVIDER=cloudflare`; sem isso, nada muda.

### Corrigido (rota do contrato com a comparação do gate, BK-G97, ST-1369, branch `fix/guard-caminho`)

- O guard acha a rota do contrato com a mesma comparação do gate, então o contrato e os patches virtuais de uma rota valem também para as grafias equivalentes do caminho dela. Só muda instalações com contratos. Quem trata duas grafias como rotas diferentes deve declarar as duas; cada uma mantém as próprias regras. O caminho enviado à aplicação não muda.

### Corrigido (resposta da zona de engano, BK-TRAP27, BK-TRAP28, branch `fix/engano-corpo`)

- Os hashes bcrypt falsos passam a ter 60 caracteres, só com o alfabeto do bcrypt e sem final repetido, e seguem rastreáveis. Um corpo gotejado termina dentro do tempo da rota da borda, sem JSON cortado.

### Corrigido (CI da liberação: imagem dos runners e shellcheck fixos, branch `fix/ci-ubuntu2404-release`)

- A liberação da v0.1.29 não saiu: o job build rodava todas as lanes no `ubuntu-latest`, que passou a ser o Ubuntu 26.04 (OpenSSL 3.5), e a lane hardening exige o OpenSSL 3.0 dos servidores (BK-CR01). A lane hardening ganha um job próprio no `ubuntu-24.04` no `release.yml`, como já era no `ci.yml`, e o build espera por ela. Nenhum workflow usa mais `ubuntu-latest`: o resto fica fixo no `ubuntu-26.04`, a imagem que já rodava (`.github/actionlint.yaml` declara o rótulo ao actionlint fixado).
- O shellcheck da CI fica fixo em `tools/ci/versions.env` (0.11.0, o mesmo daqui), instalado por `tools/ci/shellcheck-pin.sh` com o sha256 do pacote oficial conferido antes de extrair. O do Ubuntu 24.04 é mais velho e reprovava 37 avisos SC2015 que o 0.11 aceita, o que derrubou a lane hardening do `ci.yml`.
- `go/cmd/possessio-gate`: a linha "contratos em vigor" passa inteira pelo `logSafe`. O CodeQL (`go/log-injection`) seguia a versão, um número, desde o decodificador de JSON que também lê o corpo dos pedidos. O texto da linha não muda (`TestGuardWatchLogLine`); a consulta, rodada aqui, deixa de acusar.
- As provas em Docker da lane hardening (`mtls.test.sh`), que rodaram pela primeira vez no GitHub com a v0.1.30, falhavam em dois pontos. A imagem de teste do gate (`deploy/hardening/images/gate-go.Dockerfile`) compila agora no `golang:1.27.5` fixado em `images.lock`, a versão do `go.mod`; o `chainguard/go` fixado era anterior a ela. A validação do Envoy de produção monta a pasta da camada de runtime (`/etc/envoy/runtime`), que o Envoy vigia já na validação e que o instalador cria em produção. Se a imagem não compilar, o teste agora mostra o erro do `go build` em vez de escondê-lo; foi assim que apareceu a causa: o `.dockerignore` da imagem só deixava entrar arquivos `.go`, e o gate embute outros (`go:embed` em `bsig`, `license` e `reonboard`). O contexto leva o módulo `go/` inteiro, e o `images.test.sh` confere isso contra o `go list` das dependências do `possessio-gate`.
- `pgint.test.sh`: a sonda de prontidão do PostgreSQL descartável passa a ser por TCP (`pg_isready -h 127.0.0.1`). O socket Unix da imagem fica em `/tmp`, e a sonda por `/var/run/postgresql` nunca respondia, embora o banco estivesse no ar e os testes `pgint` passassem.
- `tools/ci/test/runner-pin.test.sh`, na lane policy, prova as três coisas: sem `ubuntu-latest`, hardening no 24.04 nos dois workflows com o build esperando por ela, e shellcheck fixo antes de cada lane.
### Corrigido (volta da atualização com a borda de antes, branch `fix/volta-envoy`)

- Na atualização pelo instalador por cima, a borda (`/etc/possessio/envoy.yaml`) era refeita pela versão nova antes da subida. Se a versão nova não subia, a de antes voltava com a borda nova, que ela não conhece (por exemplo, a checagem do gate por `grpc_health_check`). Agora a borda de antes fica guardada até a subida decidir: na volta, ela é reposta e o Envoy é recriado com ela; se a nova sobe, a cópia some. `upgrade.test.sh` prova a volta, a subida, a falha das duas e a borda igual; cinco mutantes morrem.
### Corrigido (matrícula do Android com Key Attestation, BK-A18, branch `fix/enroll-android-key`)

- Nenhum aparelho Android conseguia concluir a matrícula com atestação: o `possessio-enroll` calculava o desafio com o SPKI da chave mTLS, que no Android só existe depois de o desafio ser fixado, e a cadeia da outra via do SDK (`attest()`) era de outra chave. Tudo era recusado com `ATTESTATION_INVALID`. Agora o hash de `android-key` leva `-` e a folha da cadeia precisa ser a chave mTLS do aparelho. O App Attest não muda.
- A cadeia de aparelhos que saíram de fábrica com uma emissão anterior da raiz RSA do Google era recusada (`chain`): a chave é a da raiz fixada, mas o certificado é outro. Achado num moto g22 físico (Android 12, raiz de 2021). Outra emissão autoassinada, com o mesmo nome e a mesma chave da raiz configurada, agora só sai do fim da cadeia; a âncora e o prazo dela continuam os da raiz fixada (BK-B18). Mesmo nome com outra chave segue recusado.

### Corrigido (instalação parada por falta do SQL, branch `fix/pacote-sql-current`)

- A instalação e a atualização copiavam o pacote para `/opt/possessio/<versão>` sem `deploy/sql`, e o `start.sh` parava com "gate-read-side.sql fora do pacote" (v0.1.26 numa máquina limpa). A cópia leva a pasta, e os testes conferem a cópia, não só o tar.

### Corrigido (promote do guard antes da carga, ST-1287, branch `fix/guard-promote-desde-carga`)

- `guard.sh promote` só conta pedidos a partir da carga do contrato em vigor pelo gate. Logo depois de um `apply`, antes dessa carga, ele contava o log inteiro (ou desde o contrato anterior) e aceitava bloquear sem observação. Agora não conta nada e recusa: "o gate ainda não carregou este contrato". `--force` segue promovendo, com o aviso. `status` diz o mesmo.
- A contagem passa a incluir os arquivos girados do log de decisão. Antes, ela só via o arquivo atual, de até 24 h.
### Adicionado (até 128 aplicações por borda, BK-CD84, BK-BAN39, branch `feat/apps-sem-teto`)
### Adicionado (até 128 aplicações por borda, BK-CD92, BK-BAN39, branch `feat/apps-sem-teto`)

- Uma borda protege até 128 aplicações (antes, 9). O número vem de um lugar só: `go/applimit` no Go e `deploy/container/lib/apps-max.sh` nos scripts do instalador, conferidos por teste. `apps.sh`, o assistente, a console, o `guard.sh` e o `possessio-cfban trap suggest` aceitam índices de dois e três dígitos, sempre na ordem do arquivo (`APP_2` antes de `APP_10`); 129 aplicações, ou uma chave acima do teto, são recusadas com o teto na mensagem. A licença continua só avisando quando passa do que ela permite.
- O `apps.sh` passa os hosts virtuais ao awk por arquivo: com mais de umas 35 aplicações, no Linux, a variável de ambiente passaria de 128 KiB e a borda não seria gerada. A configuração gerada para até 9 aplicações sai igual byte a byte. A leitura do `apps.env` deixou de abrir dois processos por linha.
- O ban na Cloudflare por nome aceita até 128 nomes (antes, 32). Nomes que não cabem numa regra são repartidos em grupos, uma regra por grupo, dentro do teto de 10 regras da integração; sem lugar, o bloqueio continua caindo para a zona inteira com aviso. Medição da borda com 10, 50 e 100 aplicações em `deploy/lab/apps-ceiling`.
### Adicionado (modelo positivo do WAF na instalação, BK-PM29..PM33, ST-1350..ST-1352, branch `feat/modelo-positivo-instalacao`)

- O modelo positivo do WAF pode ser ligado na instalação padrão, desligado por padrão: `POSSESSIO_POSITIVE=learn` no `host.env` cria uma vez a chave HMAC da instalação (64 hex, 0400, numa pasta que sobrevive ao reinício e nunca trocada) e soma o `compose.positive.yaml`, com as opções `-positive-*` no WAF. Desligado, o WAF sobe exatamente como antes.
- O timer `possessio-positive-promote` aprende de hora em hora (com `learn`) e avalia o modelo em vigor; com `observe`, promove sozinho só pela política de sempre (72 h do mesmo modelo, 10 000 pedidos de 50 origens, 0,1 % de recusas hipotéticas). `positive-promote.sh now --reason` promove à mão sem baixar nenhum piso e grava quem e por quê; `demote` volta a observar; `undo` devolve o estado de antes, byte a byte.
- Documentação do guia de autoinstalação em inglês, português, espanhol e chinês simplificado (`docs/self-install.md`, `docs/pt-BR/`, `docs/es/`, `docs/zh-Hans/`).

### Corrigido (modelo positivo congelado no primeiro modelo em `learn`, BK-PM34, PMT-26, branch `fix/positive-shapes-learn`)

- Com `POSSESSIO_POSITIVE=learn`, o WAF parava de registrar a forma dos pedidos assim que o timer gravava o primeiro modelo, e as rodadas seguintes davam sempre "learned the same model": o modelo ficava congelado no primeiro, ao contrário do que a documentação diz. Agora o `compose.positive.yaml` passa `-positive-shapes` ao WAF, ligado pelo `start.sh` só em `learn`; em `observe` continua desligado, para o journal não crescer. O defeito estava só na branch `feat/modelo-positivo-instalacao`, ainda sem versão publicada.

### Atenção: quem está na v0.1.28 precisa rodar o comando de instalação uma vez

- **Na v0.1.28, em servidores sem o grupo 65532 (como o Ubuntu 24.04 de fábrica), a guarda da atualização automática não sobe, então a v0.1.29 não chega sozinha.** Rode uma vez o comando de instalação do README no servidor: ele cria a conta `possessio-svc` (65532), refaz as unidades e religa as que estavam paradas, e mantém a configuração que já existe (BK-CD87). Depois disso a atualização automática volta a valer (BK-OP112, BK-OP113).

### Adicionado (WebSocket e long polling por aplicação, BK-WS01 a BK-WS07, ST-1300 a ST-1302, branch `fix/socketio-websocket`)

- Aplicações com WebSocket, como as que usam socket.io ou SignalR, recebiam 403 (`upgrade_failed`) da borda, e o long polling que espera mais de 15 s pela resposta recebia 504. Agora há duas opções por aplicação no `apps.env`, as duas desligadas por padrão: `POSSESSIO_APP_n_WEBSOCKET=on` e `POSSESSIO_APP_n_IDLE_TIMEOUT` (segundos, de 5 a 60; padrão 15). O assistente de instalação pergunta o WebSocket, e a tela "Aplicações protegidas" da console muda as duas; o admin aplica com `apps.sh apply`.
- Com o WebSocket ligado, o handshake passa pelo WAF e pelo gate como qualquer pedido da aplicação; as mensagens depois dele não, então a aplicação precisa conferi-las. Cada aplicação tem no máximo 256 WebSockets, 60 s de inatividade e 1 h por conexão, e os handshakes de um mesmo endereço têm balde próprio. As outras aplicações continuam recusando o upgrade.
- Numa aplicação com WebSocket e com a guarda de saída, a rota de WebSocket fica sem a guarda (BK-WS07): as mensagens depois do handshake não passam por ela, como já não passam pelo WAF nem pelo gate. O `apps.sh check` e o `apps.sh egress-edge` avisam; as outras rotas da aplicação continuam com a guarda.
- Sem as opções, a borda gerada é a mesma de antes, byte a byte.
### Corrigido (testes shell iguais em sh e em bash, branch `fix/installer-test-posix`)

- `sh installer.test.sh` no macOS dava 386/388: no `/bin/sh` de lá (bash em modo POSIX) `VAR=x funcao` deixa `VAR` posta depois da função, e o caso seguinte do `promote --force` herdava o mínimo inválido. A CI chama os testes com `bash` e não via. Rodados com `sh`, o rollover dava 34/68, o devices 59/73, o waf-promote 63/71 e o support-spool 17/21.
- `deploy/hardening/test/lib.sh` recomeça o teste em bash quando ele começou em sh (e para com a mensagem se o bash continuar em modo POSIX) e traz `h_env VAR=valor... comando`, que põe as variáveis só durante a chamada de uma função do teste. As 46 linhas com atribuição antes de função que vazava para a chamada seguinte, em cinco suítes, passaram a usar `h_env`; `heal.sh` e `fuzz.test.sh` repõem à vista; `zd_edge_ready` recebe o prazo como argumento em vez de `POSSESSIO_EDGE_WAIT=$1` antes da chamada.
- Novo `deploy/container/test/func-prefix-assign.sh` (com teste e mutantes), no `run.sh`: aponta `VAR=x funcao` seguida de outra chamada da mesma função que não repõe `VAR`, fora de comentário, here-document e subshell.

### Corrigido (atualizar à mão com o instalador, BK-CD87, BK-CD88, BK-OP123, ST-1294, branch `fix/instalador-por-cima`)

- Rodar o instalador sobre uma instalação que já existe regravava a configuração do gate: sumiam as chaves do provedor de identidade, e uma rota em bloqueio voltava para monitor. Agora a configuração, o certificado público e os usuários do Redis ficam.
- O mesmo acontecia com o `apps.sh apply`, que apagava as chaves do provedor de identidade a cada mudança de aplicação. Agora só as rotas das aplicações, a origem padrão e o desafio mudam; a rota posta à mão fica.
- O `apps.sh apply` recriava tudo a cada vez, também sem mudança, com até 36 s de página de manutenção ou alguns segundos de erro. Agora só troca o que mudou, com o gate lado a lado, e a matrícula de aparelhos não leva mais as aplicações para a página.
- O instalador reiniciava o Docker mesmo sem mudança, a aplicação ficava fora e a versão antiga voltava por cima da nova. Agora a troca é a mesma da atualização automática, e se a versão nova não sobe a anterior volta.
- A versão instalada à mão passa a ser observada pela guarda da atualização automática.

### Corrigido (Docker reiniciado ou atualizado, BK-OP119, ST-1292, branch `fix/docker-nao-derruba`)

- Parar, reiniciar ou atualizar o Docker do servidor, também pelas atualizações automáticas do sistema, derrubava a proteção inteira: a unidade da pilha exigia o Docker, e o systemd removia os contêineres antes. Agora eles continuam no ar. Quem já instalou tem a unidade corrigida na próxima subida.

### Corrigido (renovação dos certificados internos no OpenSSL 3.0, BK-CR01, branch `fix/certs-openssl30`)

- No Ubuntu 22.04 e 24.04 e no Debian 12, que trazem o OpenSSL 3.0, os certificados internos não eram renovados: um ano depois da instalação os componentes deixariam de se falar e a proteção pararia. O `certs.sh` avisava, mas não conseguia assinar. Agora renova também neles.

### Corrigido (dois gates com regras diferentes, BK-OP125)

- A troca lado a lado do gate só acontece quando o gate no ar lê o mesmo `possessio-gate.json`. Arquivo gravado depois da partida dele: troca no lugar, sob a página de manutenção, para nunca haver um gate com a regra velha atendendo ao lado de um com a nova. O `apps.sh apply` não regrava um `possessio-gate.json` igual.

### Corrigido (apply que afrouxava sem aviso, BK-CD89)

- `apps.sh apply` com um `apps.env` que diz `monitor` para uma rota que está em bloqueio no gate em uso agora para, diz qual rota e mostra o comando `apps.sh demote`. Só segue com `--allow-demote`; `demote` e `undo` já o passam. Apertar continua sem trava.

### Corrigido (versão esquecida pela atualização automática, BK-OP122)

- Uma versão que saía enquanto a anterior ainda estava nas 48 h de observação era recusada pela guarda e nunca mais oferecida: a busca a via já conferida e guardada e parava ali. Agora, com a guarda parada, sem oferta pendente e sem a marca de ruim, ela é oferecida de novo com o digest conferido.

### Corrigido (gate parado respondia 403, BK-L7-27, branch `fix/borda-503-gate-parado`)

- Na borda instalada, com o gate parado ou reiniciando o cliente recebia 403, que um app lê como credencial inválida, e com o WAF parado, 500. Agora recebe 503 com `Retry-After`, como na borda de referência. Nada passa sem conferência, antes ou depois.

### Corrigido (serviços do servidor sem a conta 65532, BK-OP112, branch `fix/grupo-65532`)

- Em servidores sem o grupo 65532, como o Ubuntu 24.04 de fábrica, o agente de operação, a guarda da atualização automática e as cópias de log não subiam (`status=216/GROUP`): a tela de operação ficava sem dados e nenhuma versão era instalada sozinha. O instalador e a subida da pilha criam a conta `possessio-svc` antes das unidades. Quem já instalou precisa atualizar uma vez pelo comando de instalação, ou criar o grupo com `sudo groupadd --system --gid 65532 possessio-svc`; depois disso a atualização automática volta a valer.
### Corrigido (conferência das imagens com carimbo de tempo assinado, BK-H22, branch `fix/cosign-timestamps`)

- O `verify.sh` recusava imagens cuja hora de assinatura vem de uma autoridade de tempo, e não do log: é o caso das versões novas do Redis e do Postgres, e a pilha que as trouxesse não subiria. As duas formas passam, com a mesma identidade, o mesmo emissor e o log exigidos; sem hora provada continua recusada.
### Corrigido (executor das trocas parado pelo systemd, BK-OP113, branch `fix/executor-em-laco`)

- Depois da primeira troca, o systemd podia parar o executor por excesso de partidas, e o pedido seguinte da guarda, também o de volta, ficava sem resposta. O executor passa a esperar a guarda ler a resposta, e a unidade não tem mais esse limite.
- A versão nova era observada pela guarda da anterior até o servidor reiniciar. A guarda nova entra assim que a troca é respondida.
### Corrigido (CI roda os testes com Redis e PostgreSQL reais, branch `fix/ci-pgint`)

- A lane hardening da CI ganha um passo com `POSSESSIO_HARDENING_DOCKER=1` que roda `mtls.test.sh` (gate com Redis e PostgreSQL reais em mTLS, tag `redisint`) e o novo `deploy/hardening/test/pgint.test.sh` (os `TestPostgres*` de `go/enroll`, tag `pgint`). Antes nenhuma lane da CI comum ligava as provas em Docker, e os testes com essas tags só compilavam.
- `pgint.test.sh` sobe a imagem do PostgreSQL que o compose já fixa por digest (`images.lock`), só em 127.0.0.1, com `--rm`, sem capacidades e só leitura, e a derruba por trap. Falha se menos de 8 `TestPostgres*` passarem ou se algum se pular, para o teste com tag nunca passar sem rodar.

### Corrigido (testes de PostgreSQL da matrícula, branch `fix/enroll-pg-tag`)

- Os 8 testes `TestPostgres*` de `go/enroll` que pedem PostgreSQL real se pulavam quando faltava `POSSESSIO_TEST_PG_URL`. Agora ficam em `postgres_test.go` com a tag `pgint` e falham sem a variável, em vez de se pular; saíram de `tools/ci/go-skips.txt`. `GO_INT_TAGS` passa a `redisint pgint`, então a lane go compila esses testes (também com `GOOS=linux`) e os lista como "compila sem rodar".
- Nenhum teste de contêiner roda esses 8 ainda: o PostgreSQL do `mtls.test.sh` só aceita os papéis do gate e da matrícula em TLS mútuo, e os testes criam e apagam tabelas. Para rodar: `POSSESSIO_TEST_PG_URL=postgres://... go test -tags pgint -run TestPostgres ./enroll/` contra um banco descartável, com um papel dono do esquema.
### Adicionado (guarda de saída no SIEM, BK-QC19, BK-T88, BK-CD85, branch `fix/egress-siem`)

- Os achados da guarda de saída vão para a telemetria e para os destinos SIEM, com gravidade e CWE, sem valor de cliente.
- Quem entrou pelo login da aplicação continua identificado depois de um reinício da guarda de saída, até o prazo daquele login. O arquivo é cifrado, com a chave fora da pasta de dados.
- A conferência do instalador e o `possessio-ops` somam os 192 MiB da guarda de saída quando ela está ligada, e não os exigem quando está desligada.
- Revisão: o arquivo dos logins fica preso também à instalação (SHA-256 da CA interna no AAD); a chave `state.key` passa a 0600 do usuário do contêiner, e o serviço recusa chave que outro lê.
- Revisão: o ingest da telemetria só leva ao SIEM atributo da guarda de saída no formato que o serviço escreve (HMAC, nomes, identidade conhecida).
- Revisão: o `restart_test.go` da telemetria volta ao da base; a correção do teste sob carga é a do 3581bfde.

### Adicionado (guarda de saída opcional, S-0038, BK-QC16 a BK-QC18, BK-CD84, BK-CO49, branch `feat/egress-opcional`)

- A guarda de saída (`possessio-egress`) entra no instalador, desligada por padrão. Ligada com `egress.sh on`, registra quando uma rota escolhida entrega a um cliente os dados de outro, pelos registros-isca ou pelo campo de dono declarado, e não bloqueia.
- `egress.sh promote APP` passa a bloquear, depois de mostrar o que seria bloqueado e com pelo menos 1.000 respostas lidas; `demote` e `undo` voltam.
- A tela Guarda de saída mostra o que foi visto, os últimos achados e como ligar. Antes aparecia como indisponível.
- Modificado: os registros-isca também começam em observação (antes, em bloqueio), e em observação nada é retido nem recusado, nem quando o serviço para.
- `csp-edge` e `egress-edge` do `apps.sh` convivem na mesma borda, em qualquer ordem.
- Revisão: em observação o pedido segue com o `accept-encoding` que veio (antes a guarda o tirava e o cliente recebia a resposta sem compressão); só rota com relação em bloqueio pede resposta sem compressão.
- Revisão: `promote` abaixo de 1.000 respostas recusa também sem `--yes`, e situação com mais de um minuto (serviço parado) não conta; `egress.sh` trava contra dois comandos que mudam a guarda ao mesmo tempo (`$CONF/egress.lock`).
- Revisão: `egress.sh owners` lê o arquivo uma vez só, e o que foi conferido é o que entra (ST-1283); arquivo de logins recusado vira `APP.state.recusado` antes de ser sobrescrito, e o alarme o cita (ST-1281). Os riscos que ficam abertos estão no modelo de ameaças: arquivo antigo reposto (ST-1280), rotação da CA interna (ST-1282) e `undo` não atômico (ST-1284). ST-1285 e ST-1286 fecham com o filtro de observação.
- Decisão: em observação a borda liga o filtro `possessio.egress_observe`, com `observability_mode: true`: o Envoy manda a cópia de pedido e resposta sem esperar o serviço, e um serviço travado não atrasa mais a resposta. Cada filtro manda o seu modo no metadado `x-possessio-egress-mode` (`observe` ou `enforce`), e é ele que diz ao serviço se pode recusar; divergência com o `observability_mode` do pedido gera alarme e vale o metadado. Sem metadado válido, stream síncrono é recusado com 503 (falha fechada) e stream de observação é lido como observação, os dois com alarme. Na observação o serviço nunca recusa e guarda só o login (até 64 KiB) e a resposta coberta. Em bloqueio segue o filtro síncrono, com `message_timeout: 0.5s` e 503 sem o serviço.
- Decisão: em observação o serviço lê uma cópia descomprimida da resposta `gzip` ou `deflate`, com teto de 1 MiB de saída e razão de 100:1; acima disso, ou com stream cortado, a resposta é ininspecionável. A resposta do cliente segue intocada, e a aplicação que comprime junta as 1.000 respostas do `promote` sem `--force`. `br` segue ilegível; `enforce` nunca descomprime.
- Revisão: os 4 testes `TestStepCA*` de `go/pki` ficam atrás da tag `stepcaint` e falham sem o step-ca, sem `t.Skip` em tempo de execução; `GO_INT_TAGS` passa a `redisint pgint stepcaint` e saem 4 linhas de `tools/ci/go-skips.txt`. Os de PostgreSQL seguem a `fix/enroll-pg-tag`.
- Revisão: o arquivo de logins e o `host.env` são lidos sem `#nosec`: cada conversão de inteiro tem checagem explícita antes, e o `host.env` é lido pela raiz do diretório.
### Documentado (`.env` no caminho, BK-WAF69, branch `fix/waf-env-js`)

- O WAF recusa `.env` em qualquer ponto do caminho, inclusive `/static/.env.js`, pela lista de arquivos restritos do CRS (regra 930130). É de propósito e agora está na especificação, com teste. Um front que publica configuração com esse nome deve usar outro, como `env.js`.
### Corrigido (grep que sai cedo sob pipefail)

- Testes e scripts com `pipefail` não usam mais `algo | grep -q` (nem `-m`, `-L`): o grep saía no primeiro casamento, quem escrevia levava SIGPIPE e o passo falhava à toa. Viraram `grep ... <<<"$saida"` ou a saída guardada antes. `deploy/container/test/pipefail-grep.sh` proíbe o padrão no repositório, e o `run.sh` o roda.

### Adicionado (contratos por aplicação no gate instalado, BK-G94 a BK-G96, BK-CD83, BK-CO48, branch `feat/guard-padrao`)

- O gate instalado confere os pedidos contra contratos por aplicação, lidos de um arquivo local assinado com a chave do operador. Vem ligado, sem contrato, e todo contrato começa em observação: registra o que recusaria e não bloqueia. `POSSESSIO_GUARD=off` desliga.
- `guard.sh` aplica, promove, desfaz e remove contratos no servidor. Arquivo sem assinatura ou alterado é recusado, com alarme, e a última versão aceita segue valendo.
- A tela Contratos mostra a assinatura, o contrato em vigor e o que ele recusaria, e prepara o comando. Antes aparecia como indisponível.
- O log de decisão e o SIEM ganham `contract_action`, `contract_type` e `contract_field`, sem valores.
- `POSSESSIO_GUARD=off` fica registrado no log de decisão encadeado (`guard-off`), não só na saída do gate.
- `guard.sh` faz uma mudança por vez (trava na pasta dos contratos) e recusa guardar a chave do operador dentro da pasta que gate e console montam.

### Alterado (testes de integração)

- O teste do gate com Redis e PostgreSQL reais em mTLS roda só com a tag `redisint`, como os outros desse tipo, e falha sem o laboratório em vez de se pular.
### Corrigido (console lê o pacote aplicado, branch `fix/console-sync-bundle`)

- Com o sync do plano de controle ligado (`POSSESSIO_SYNC_CONFIG=/etc/possessio/sync/sync.json` no `host.env`), o `start.sh` soma o `compose.sync.yaml`: o gate recebe a configuração do sync só leitura e a pasta de estado dele, e a console recebe `-sync-bundle` apontando para uma cópia só leitura só do `bundle.json` aplicado, numa pasta própria. Antes nenhum compose passava o pacote, e a tela Política e pacotes nunca o mostrava. A pasta de estado do gate (âncora, registro) continua só dele.
- A unidade `possessio-sync-bundle.path` recopia o pacote a cada troca, como o usuário 65532, sem seguir link e com no máximo 1 MiB: o gate grava por rename, e montar o próprio arquivo deixaria a console presa ao pacote de quando subiu.
- Toda subida com o sync ligado (a instalação e cada atualização passam pelo `start.sh`) refaz `/etc/possessio/sync-trust/trust.json` com `possessio-gate sync-trust`, pela imagem do gate já verificada, sem rede. Se falhar, a subida avisa e segue, e a tela diz que a console não tem o arquivo de confiança. Com o sync desligado nada muda.

### Corrigido (console verifica o pacote, branch `fix/console-verifica-pacote`)

- A tela Política e pacotes confere de verdade a assinatura do pacote aplicado (`-sync-bundle`) com o verificador do próprio gate (`cpsync.VerifySignatures`): "Verificado pela console" só quando confere com a raiz de confiança; senão "Não verificado pela console", em destaque, com o motivo (sem arquivo de confiança, arquivo inválido, sem assinatura, assinatura que não confere, chave de outra raiz, outra organização, pacote que o gate recusaria).
- `possessio-gate sync-trust -config POSSESSIO_SYNC_CONFIG -out ARQUIVO` grava o arquivo público de confiança: só a organização do certificado do gate, as raízes, as segundas partes e os algoritmos, em JSON canônico. JWK com `d` ou membro fora da lista pública recusa tudo. URL, certificado e chave do gate nunca entram.
- A console ganha `-sync-trust`; o Compose monta `/etc/possessio/sync-trust` só leitura e só na console, e o instalador cria a pasta vazia. Sem plano de controle nada muda: a tela diz que a console não tem o arquivo de confiança.

### Corrigido (console: demote sem dono e pacote não verificado, branch `fix/console-demote-policy`)

- O demote que a console prepara para uma aplicação sem dono vem com `--owner '<seu-e-mail>'` e um aviso para o admin trocar pelo próprio e-mail; antes o comando falhava por falta de dono. O `apps.sh` recusa o marcador como está, sem mexer em nada.
- A tela Política e pacotes diz, em destaque, que o pacote não foi verificado pela console: o gate confere a assinatura antes de aplicar, mas a console não tem a raiz de confiança.

### Adicionado (revogar, suspender e reativar aparelho, BK-CD82, BK-CO47, branch `feat/aparelhos-revogar`)

- `devices.sh revoke`, `suspend` e `resume` mudam um aparelho do cadastro no servidor, pelo `possessio-enroll`, com a linha na auditoria encadeada. Repetir o comando não muda nada; revogar pergunta antes e não tem volta.
- A tela Aparelhos mostra o comando pronto do aparelho escolhido. A console continua sem gravar no cadastro.
- `POST /v1/operator/devices/{id}/suspend` e `resume` respondem 200 quando o aparelho já está no estado pedido (antes, 409).
- `devices.sh setup` recusa valor com quebra de linha, que entrava no `host.env` como outra linha.

### Modificado (telas Contratos e Guarda de saída, BK-CO46, branch `feat/telas-guard-saida`)

- As telas Contratos e Guarda de saída explicam o que cada parte faria, o que protege hoje e que não há o que ligar nesta versão, em vez de só "ainda não".

### Adicionado (tela Contenção e cura, BK-CO45, branch `feat/tela-contencao`)

- A tela Contenção e cura mostra, por servidor legado, a trava de saída, as conexões recusadas e os arquivos web devolvidos, e diz como ligar. Antes dizia que isso não existia no produto.
- Corrigido: a console perdia a linha da simulação da trava de saída, porque a lista do que seria bloqueado vem em outro formato.

### Adicionado (tela Parâmetros, BK-CO44, branch `feat/tela-parametros`)

- A tela Parâmetros reúne os valores com que a instalação roda, diz quais são padrão e onde se muda cada um. Antes aparecia como indisponível.

### Adicionado (tela Desafio anti-robô, BK-CO43, branch `feat/tela-desafio`)

- A tela Desafio anti-robô mostra como ele está configurado, se está agindo agora e quantos desafios houve, por motivo. Antes aparecia como indisponível.

### Adicionado (tela Política e pacotes, BK-CO39, branch `feat/tela-politica`)

- A tela Política e pacotes diz de onde vêm as regras em vigor, quais rotas bloqueiam e quando termina a observação de cada uma. Antes aparecia como indisponível.

### Adicionado (tela Aparelhos, BK-CO38, branch `feat/tela-aparelhos`)

- A tela Aparelhos mostra quantos celulares estão cadastrados, em que estado e as últimas mudanças, sem o usuário; com a matrícula desligada, diz o que é preciso e como ligar. Antes aparecia como indisponível.

### Adicionado (tela PKI, BK-CO37, branch `feat/tela-pki`)

- A tela PKI mostra até quando vale cada certificado (público, CAs e entre serviços), avisa antes do fim e diz como tirar o acesso de um aparelho. Antes aparecia como indisponível.
- `certs.sh list` dá nome, tipo e validade de cada certificado, sem caminho nem chave.

### Adicionado (tela Instalação, BK-CO36, branch `feat/tela-instalacao`)

- A tela Instalação mostra a versão, o estado e a imagem de cada serviço e as partes opcionais, com o comando para ligar a que está desligada. Antes aparecia como indisponível.

### Documentação (roadmap reauditado, branch `docs/roadmap-reauditado`)

- O roadmap foi conferido linha por linha contra o código e ganhou a coluna "Default installation": o que vem ligado, o que é opcional e o que é código que os serviços instalados ainda não carregam (guard, desvio no gate, guarda de saída). Telemetria, história do aparelho, política do navegador, operação, suporte remoto, engano com arquivos e certificados que se renovam saem do "ainda não". Em inglês e pt-BR; as versões em espanhol e chinês avisam que estão atrás.

### Corrigido (limites de tráfego visíveis, BK-L7-66, branch `fix/limites-visiveis`)

- A tela Limites de tráfego diz que os limites da borda recusam sempre, também em observação, com o valor por endereço (200 de uma vez, 100 por segundo), e mostra quantos pedidos foram recusados, de quais endereços e em que período. Antes, um 429 da borda não aparecia em tela nenhuma.
- O simulador de operador mandava uma rajada com 40 pedidos ao mesmo tempo, que uma aplicação lenta segurava abaixo do limite, e concluía que o limite talvez não agisse. Agora manda 400 ao mesmo tempo, mede a duração e só acusa falha quando a rajada passou do limite.

### Adicionado (bloquear agora, BK-CO35, BK-CD81, BK-WAF68, branch `feat/promover-agora`)

- `apps.sh promote` e `apps.sh demote` põem uma aplicação em bloqueio e a voltam para observação sem editar o `apps.env` à mão; `waf-promote.sh now` faz o mesmo com o WAF. Os dois mostram antes o que a observação teria recusado e perguntam; `--yes` no WAF recusa acima do teto de falsos positivos.
- As telas Aplicações protegidas e WAF têm um botão que prepara o comando e o que desfaz. A console continua sem gravar no servidor (ST-1195).

### Corrigido (sessão da console, BK-CO34, branch `fix/console-sessao-persistente`)

- Aplicar uma mudança no servidor (`apps.sh apply`) recria a console, e todo operador saía. As sessões ficam agora também na pasta de estado: só o SHA-256 do cookie, com o prazo de antes (30 minutos ociosa, 8 horas no máximo). Sair encerra de vez, trocar ou revogar passkey encerra as sessões do operador, e arquivo danificado significa que ninguém está dentro. O arquivo não entra na cópia de segurança (ST-1194).

### Corrigido (ban na Cloudflare só nos nomes protegidos, BK-BAN33..BAN38, branch `fix/ban-cloudflare-por-host`)

- O ban na Cloudflare passa a valer, por padrão, só nos nomes das aplicações protegidas: em vez de uma regra IP Access na zona inteira, o `possessio-cfban` põe o endereço numa regra personalizada do WAF da zona (`(ip.src in {...} and http.host in {...})`, fase `http_request_firewall_custom`), uma regra por jail e modo com muitos endereços. Um ban decidido pela evidência de uma aplicação não bloqueia mais o participante, ou o cliente, em outros nomes da mesma zona que o Possessio não protege. Chaves novas do `ban.env`: `POSSESSIO_BAN_CF_SCOPE=hosts|zone` e `POSSESSIO_BAN_CF_HOSTS` (a console preenche com os endereços públicos do `apps.env`). IPv6 bloqueia o `/64`, salvo quando ele encosta numa faixa que nunca é bloqueada. Sem lugar para a regra (teto de 10 regras da integração, limite do plano ou outra recusa), o ban cai para a regra IP Access da zona, com aviso no log do fail2ban, e o `ban.sh sync` o leva de volta quando houver lugar. Uma trava por servidor evita que o timer e o fail2ban sobrescrevam a mesma regra. Desligar a regra `possessio-ban:<jail>` no painel da Cloudflare para o bloqueio sem deploy.
- Quem atualiza com um `ban.env` sem `POSSESSIO_BAN_CF_SCOPE` continua com o ban na zona inteira, como antes; o `ban.sh apply` (pelo `check` e pelo `verify`) diz isso a cada execução. Para limitar, prepare o `ban.env` de novo na console (ou acrescente `POSSESSIO_BAN_CF_SCOPE=hosts` e `POSSESSIO_BAN_CF_HOSTS=...`), dê ao token também Zone · Zone WAF · Read e Edit e aplique com `ban.sh apply`, que reconcilia na hora. Ameaças ST-1253 a ST-1255.
- Revisão do escopo de nomes: qualquer falha da regra personalizada (token sem Zone WAF, ponto de entrada ilegível, 429 ou 5xx depois das novas tentativas, resposta malformada, limite do plano, teto de 10 regras) cai para a regra IP Access da zona com aviso e motivo no log do fail2ban e no `ban.sh sync`, em vez de deixar o endereço sem bloqueio; o unban tira as duas formas mesmo quando uma falha; a expressão só é escrita com nomes no formato DNS (TLD IDN em A-label aceito); a trava padrão sai de `/run/lock` (gravável por qualquer usuário local) para `/run/possessio-cfban.lock`, e um ban que não consegue a trava vai para a zona; a console avisa quando o `ban.env` em vigor é de zona.
### Corrigido (telemetria no reinício, branch `fix/telemetria-reinicio`)

- Um log seguido do fim (o Tetragon sempre, os outros quando o arquivo de posições está ilegível, e as entradas do `possessio-history`) marcava o fim no primeiro Poll, não na partida. Linha escrita entre a subida e a primeira leitura se perdia e não chegava ao SIEM. O fim agora é o da partida; se o arquivo foi girado ou truncado nesse intervalo, o novo é lido desde o começo.
- `TestRestartSendsEachEventOnce` falhava sob carga com rid-5 e rid-6 em dobro: o teste reescrevia o log inteiro com a telemetria rodando, e o seguidor via o instante do arquivo vazio como truncamento. O teste agora só acrescenta, como o gate, e espera a marca da posição de partida em vez de dormir 200 ms.

### Adicionado (troca de componente sem derrubar o tráfego, BK-OP61..BK-OP68, ST-1222..ST-1227, branch `feat/troca-sem-queda`)

- O `start.sh` troca gate, WAF e política do navegador com o novo ao lado do antigo, e o Envoy com um segundo Envoy atendendo a porta enquanto o dele é recriado. Vale para a atualização automática, a volta e o `apps.sh apply`. Uma versão que não fica pronta é retirada com a antiga ainda atendendo.
- Redis, PostgreSQL e o que mais só pode ter uma instância são trocados com a página "em manutenção" no ar: 503 com `Retry-After`, dada pela borda antes de tudo; nenhum pedido chega à aplicação sem a proteção.
- Gate, WAF e `possessio-csp` param sem perder o que têm na mão. Antes morriam no SIGTERM, com as linhas da fila do registro de decisões.
- `POSSESSIO_ROLLOVER=off` no `host.env` volta à troca no lugar.

### Corrigido (revisão da troca sem queda, mesma branch)

- Um `start.sh` morto no meio da troca (timeout do systemd, Ctrl-C) deixava o gate, o WAF ou a CSP novos no ar ao lado dos antigos. A saída agora retira o novo, e o antigo continua.
- O antigo só sai quando o novo passou na observação inteira, sem oscilar, e o Envoy da porta já o escolhe. Antes bastava o Docker dizer que estava pronto.
- Se o Envoy da porta não voltasse pronto na troca da borda, o desvio para o segundo Envoy saía e a porta fechava. Agora o desvio e o segundo Envoy ficam, com alarme, até o da porta estar pronto.
- Uma instância nova fica fora da conta do Envoy, panic incluído, até passar no primeiro teste de saúde; o `/readyz` do WAF e da CSP só sobe com a porta aberta e o certificado lido.

### Corrigido (Vault local, mesma branch)

- Com o Vault local, todo `start.sh` numa pilha no ar recriava parados os contêineres que mudaram antes de subir os novos. Esse passo agora só roda com o gate parado.

### Corrigido (instalação parada por falta do SQL, branch `fix/pacote-sql-current`)

- A instalação e a atualização copiavam o pacote para `/opt/possessio/<versão>` sem `deploy/sql`, e o `start.sh` parava com "gate-read-side.sql fora do pacote" (v0.1.26 numa máquina limpa). A cópia leva a pasta, e os testes conferem a cópia, não só o tar.

### Corrigido (CI, job swift sem runner, branch `fix/ci-swift-runner`)

- O job swift do `ci.yml` e do `release.yml` roda em `macos-15-intel` (Xcode 16, Swift 6.1) com timeout de 45 minutos: no pool macOS arm64 (`macos-26`) o GitHub cancelava o job sem runner por falta de capacidade, e a CI e a liberação não fechavam. O job continua obrigatório no `ci-gate` e antes do build da liberação; `tools/ci/test/swift-job.test.sh` confere isso.

### Adicionado (vigia de componentes, BK-EX61..EX72, branch `feat/vigia-componentes`)

- `possessio-advisory components`: lê os avisos de segurança e as releases públicas de tudo o que a suíte fixa (Envoy, Tetragon, Keycloak, Vault, SPIRE, step-ca, cosign) e, uma vez por semana, também versão nova e imagem refeita (Redis, PostgreSQL e bases). Diz o que está pendente, com prazo por severidade (crítica 72 h, alta 7 d, média 30 d), e escreve um plano de trocas; `apply` o transforma em diff e nada é aplicado. Uma imagem nova no `images.lock` sem dono na tabela faz a rodada falhar. Sem dependência nova.
- `deploy/hardening/component-swap.sh`: prova cada troca com as imagens de verdade antes de ela ser proposta. No PostgreSQL, a imagem nova tem de abrir os dados gravados pela antiga e a antiga tem de abrir de volta; versão maior nova é recusada, porque pede migração.
- Workflow agendado `advisory-components`: avisos de 6 em 6 h, rotina na segunda-feira, uma prova por componente e uma issue com o relatório e o patch do que passou. O job que abre as imagens novas não escreve nem tem segredo. Alvo local: `deploy/hardening/component-watch.sh`.
- `possessio-advisory envoy` faz a mesma leitura só para o Envoy, com as cópias do pin. Specs `envoy-advisory-watch.md` e `component-watch.md` (com par pt-BR), ameaças ST-770, ST-1220 e ST-1221.

### Corrigido (certificados internos fora do Linux, branch `fix/libressl-bash32`)

- Com o `openssl` do macOS (LibreSSL, sem `verify -no_check_time`), o `certs.sh` dizia que todo certificado "não é da CA interna: renove você" e nada se renovava. Agora recusa e diz qual `openssl` falta (OpenSSL 1.1 ou mais novo). O `start.sh` também aguenta o bash 3.2 sem aplicações na CSP.

### Mudado (política do navegador, branch `fix/csp-promove-padrao`)

- A CSP passa a promover sozinha, como a spec descreve: o padrão de `POSSESSIO_CSP_PROMOTE` é agora `attack`, que promove depois da janela limpa (14 dias de aprendizado, os últimos 7 sem mudança) e, sob ataque, na hora (BK-CP81, BK-CP83). `off` continua aceito para aprovar à mão com o `csp.sh`, e `window` promove só pela janela. Com `POSSESSIO_CSP=off` o `csp-auto` não sobe e a política fica só leitura, qualquer que seja a promoção. Quem atualiza sem `POSSESSIO_CSP_PROMOTE` no `host.env` passa a promover no próximo `start.sh`; para voltar ao comportamento anterior, `POSSESSIO_CSP_PROMOTE=off` e `start.sh`, e `csp.sh rollback` desfaz uma versão já promovida (a rota fica retida para o operador, BK-CP86).

### Segurança (Keycloak opcional, branch `fix/keycloak-26-8-4`)

- A imagem opcional do Keycloak passa da 26.4.7 para a 26.8.4, que corrige a CVE-2026-127227 (quem entra por um provedor de identidade externo assume qualquer conta local do realm, administrador incluído) e as demais falhas corrigidas até ela. A instalação padrão não usa Keycloak, e o Possessio não configura provedor externo; quem subiu com `--idp keycloak` e ligou um deve atualizar e revisar administradores, usuários e clients criados no período.
- A imagem sem shell passa ao Java as duas opções que o `kc.sh` da 26.8 acrescentou (`--add-opens=java.base/java.lang` e `--enable-native-access`). O `possessio-cli init` de laboratório usa a mesma versão.

### Corrigido (pendências dos serviços padrão, branch `fix/pendencias-lote`)

- Apagar o segmento mais novo da história do aparelho, ou cortar as últimas linhas, passava como trilha íntegra. O último checkpoint assinado fica agora fora da pasta da trilha, e quem lê acusa a que não chega até ele; toda subida assina na hora, então o SIEM tem um checkpoint desde a primeira (BK-DH23, ST-1192).
- Depois de um rollback, um serviço que só a versão nova tinha continuava no ar. O `update.sh` remove os contêineres dela que a anterior não declara, sem tocar em outra pilha do servidor (BK-OP60, ST-1193).
- O `update.sh` atualiza a ponte do suporte remoto já instalada, com a assinatura conferida; não instala nem liga ponte nenhuma (BK-RSUP20, ST-1191).
- A âncora da história ficava no volume do próprio contêiner da história, que tem a chave de assinatura: ele, ou quem grava na pasta dele, apagava a âncora junto com o fim, ou punha de volta uma mais velha, e o corte sumia. A console guarda agora uma testemunha do último checkpoint que leu na pasta de estado dela, que a história não monta; ela só anda para a frente e só aceita checkpoint da chave fixada (BK-DH24, ST-1201). O desligamento da história só apaga âncora e testemunha quando ele mesmo podou o último segmento.
- A ponte do suporte remoto nova que não reinicia no `--upgrade` dá lugar à de antes, que é reiniciada, em vez de ficar no ar quebrada (BK-RSUP20).
- Em servidor com assinatura por chave, o comando do suporte remoto mostrava o texto `<identity>`. Agora sai sem identidade, e o instalador usa a chave fixada do servidor (BK-RSUP21, ST-1190).

### Adicionado (matrícula de aparelhos na instalação em contêineres, compose-enroll fase A, BK-CD75..CD79, ST-1171..ST-1178, branch `feat/compose-enroll`)

- Desligada por padrão. Com `POSSESSIO_ENROLL_DEVICES=on` (assistente, arquivo de respostas ou `devices.sh setup`), a pilha sobe o `possessio-enroll` pelo novo `compose.devices.yaml`: endurecido como os demais, sem porta publicada, listener do operador só no loopback, redes `devices` (com a borda) e `registry` (com o PostgreSQL, sem a borda), ambas internas. Valor diferente de `on`/`off` é recusado. Nada a ver com o `POSSESSIO_ENROLL=1` dos sensores de servidor.
- CA de aparelhos em arquivo (`POSSESSIO_ENROLL_CA=file`): P-384 do host, criada pelo `devices.sh`, chave só como segredo 0400; o serviço recusa link, arquivo exposto, chave que não casa com a CA e CA vencida. Sem CRL nesta fase; o step-ca é a fase B.
- A borda ganha o host virtual do nome da matrícula (`apps.sh render`): WAF e limites, sem o gate, mTLS até o `enroll:9443`; apaga o `X-Possessio-Device-Cert` do cliente e escreve o certificado que validou. O `possessio-enroll` só aceita esse cabeçalho do certificado interno da borda e o confere de novo contra a CA de aparelhos.
- O `start.sh` aplica `enroll-write-side.sql` e `maintenance.sql` só com a matrícula ligada, com a senha do `possessio_enroll` pela entrada do `psql`; o pacote traz os dois SQL e o `devices.sh`. O `build.sh` constrói a imagem `enroll`, e a release a assina como as outras. O `certs.sh` renova o certificado do serviço.
- O assistente pergunta IdP (emissor, audiência, JWKS em https), Team ID e bundle id da Apple, Key Attestation do Android e valores de passo a mais, sem nenhum padrão no repositório, e confere tudo com `devices.sh check` antes de mexer no host.
- Também: o `check-edge-isolation` deixava as redes de um documento Compose vazarem para o seguinte e recusava por engano um override de serviço; o `labca.New` passa a recusar chave que não casa com a CA.

### Adicionado (engano ativo, branch `fix/engano-desvio`)

- Tela "Engano ativo": mostra o que vai para a jaula agora, diz o que não vai e prepara o `apps.env` para ligar ou desligar o desvio de `.env`, `.git`, backups e cópias do banco (BK-TRAP25, ST-1188).

### Corrigido (engano ativo, branch `fix/engano-desvio`)

- `POSSESSIO_EDGE_SECRET_FILES=jail` ou `notfound` derrubava a borda: o Envoy recusava a expressão dos arquivos sensíveis e não subia (BK-TRAP26, ST-1189).
- Com a jaula de pé por causa do nome isca, a procura por `.env` e `.git` nas aplicações seguia para a aplicação. Agora ela também vai à jaula, inclusive em observação, no próximo `apps.sh apply`; `POSSESSIO_EDGE_SECRET_FILES=off` mantém como era (BK-TRAP24, ST-1187).
- Toda tela da console que reescrevia o `apps.env` apagava `POSSESSIO_EDGE_SECRET_FILES`, e o desvio se desligava sozinho (BK-TRAP25, ST-1186).
- Com o desvio valendo em observação, a expressão dos arquivos sensíveis pegava caminhos que aplicações servem (`/static/.env.js`, `/assets/.env.json`, `/datasets/data.zip`, `/downloads/backup.zip`). Agora `.env` só vai com sufixo de ambiente ou de cópia (`.env.local`, `.env.production.local`, `.env.bak`; também `.envrc`) e backup e dump só na raiz ou numa pasta `backup/`, `dump/`, `db/` ou `sql/` da raiz; um teste de tabela mantém de fora caminhos de aplicação, injeção de SQL, scanner e login forçado (BK-TRAP13, BK-TRAP24, ST-1200). O limite de RE2 da borda (`re2.max_program_size`) sobe para 1000; ele só vale para as expressões da própria borda, da configuração gerada, nunca para entrada de cliente, e a validação no Envoy fixado está pendente (simulador de operador, rodada 6, numa VM). O `check-edge-tls` recusa `safe_regex` com lookaround ou a rota sem o limite (BK-TRAP26, ST-1189).
- O simulador de operador dava MON-07 como ok com indicadores de uma rodada anterior e contava como desviado qualquer pedido de reconhecimento com corpo sem HTML; agora exige um pedido desta rodada respondido pela jaula, e só caminho de arquivo sensível conta.

### Adicionado (tela de operação na instalação padrão, branch `feat/ops-padrao`)

- As telas Início, Armazenamento e Atualizações funcionam sem `--auto-update`: o `possessio-ops` do pacote assinado passa a rodar no host como unidade do systemd, também em quem só atualiza (BK-OP55, ST-1180, ST-1182). Só mede: nada é apagado por cota na instalação padrão (BK-OP56, ST-1181). `POSSESSIO_OPS=off` no `host.env` o para.
- `units.sh auto-update` liga a atualização automática numa instalação que já existe (BK-OP59). A tela Atualizações mostra a versão em execução e esse comando enquanto ela está desligada.
- `ops.json`: `measure_only`, `release_env` e, por sonda, `connect`, `ca` e `accept_refusal`. `possessio-ops run -status-dir`.

### Corrigido (operação, branch `feat/ops-padrao`)

- Nem com `--auto-update` a console recebia o status: o compose não passava `-ops-status`, e o serviço da guarda só ligava no reinício do servidor.
- Rota em enforce responde 401 à sonda, e a guarda contava isso como aplicação fora do ar (BK-OP57, ST-1183). Em instalação já feita com `--auto-update`, as sondas geradas são refeitas na próxima subida.
- A atualização automática não levava o binário do `possessio-ops` da versão nova, e o antigo ficava para sempre (BK-OP58, ST-1184).
- Rodar `install.sh apply` de novo apagava do `host.env` a pasta dos segredos, a borda gerada, o Vault local e os serviços desligados (BK-CD80, ST-1185).
- A sonda contava qualquer 401 ou 403 como gate de pé, também a recusa em texto do WAF ou da borda e um 401 sem corpo; agora só a recusa com o corpo JSON do gate (BK-OP57, ST-1183).
- Rodar `install.sh apply` de novo sem `--idp` voltava o Keycloak para `none`, perdia o `DOCKER_HOST`, os comentários e as linhas à mão do `host.env`, e trocava a data do aceite sem LSM; duas rodadas agora dão o mesmo arquivo, e assinante ou `DOCKER_HOST` com quebra de linha é recusado (BK-CD80, ST-1185).
- `units.sh auto-update` sem o binário do `possessio-ops` ou com `POSSESSIO_OPS=off` dizia "ligada" com a busca sozinha; agora recusa sem escrever unidade (BK-OP59).
- A unidade do `possessio-ops` perde o soquete local, os dispositivos e as chamadas de sistema privilegiadas, e só escreve na pasta das trocas com a guarda ligada (BK-OP55, ST-1180).
- Com `POSSESSIO_DATA_DIR` fora de `/srv/possessio`, o `possessio-ops` gravava o status em `/srv/possessio/ops` e media as pastas de lá, e a console, que monta `${POSSESSIO_DATA_DIR}/ops`, ficava sem dados; a unidade e o `ops.json` novo seguem agora a pasta de dados do ambiente, do `host.env` ou do `POSSESSIO_HOST_ENV` (BK-OP55).

### Adicionado (política do navegador na instalação padrão, branch `feat/csp-padrao`)

- A pilha de produção sobe o `possessio-csp` em observação para cada aplicação do `apps.env`, também em quem só atualiza: a borda acrescenta um cabeçalho que só relata, aprende o que as páginas carregam e não bloqueia nada (BK-CP55, BK-CP73, BK-CP74, ST-1156, ST-1161, ST-1162). O Envoy é recriado uma vez, na primeira subida com ela. `POSSESSIO_CSP=off` no `host.env` tira tudo.
- A promoção automática: com `POSSESSIO_CSP_PROMOTE=off` a tela mostra a rota como "pronta" e o operador aprova com o `csp.sh` (BK-CP57, BK-CP86); `window` promove depois da janela limpa; `attack`, também sob ataque (o padrão desde `fix/csp-promove-padrao`, acima).
- `possessio-csp seed` e `possessio-csp auto -propose`.
- A conta de memória do instalador passa de 7,38 para 7,5 GiB (11,5 GiB com o Keycloak).

### Corrigido (política do navegador, branch `feat/csp-padrao`)

- A versão automática desfeita pelo operador voltava na rodada seguinte, em segundos. Agora a rota fica à espera do operador (BK-CP86, ST-1157).
- O modo da borda sem o serviço era um só para todas as aplicações e só mudava no `start.sh`: uma aplicação em `enforce` derrubava as outras com o serviço fora, e desfazer o `enforce` deixava 503 para todas. Agora cada aplicação tem o seu modo no host virtual, `csp.sh approve`, `rollback` e o novo `edge` acertam a borda na hora, e a console avisa "política em vigor ≠ modo da borda" depois de uma promoção automática (BK-CP73, ST-1161). Scripts em `monitor` com a lista da central contam como bloqueio.
- O Envoy era recriado duas vezes numa atualização, e uma subida que falhava depois de trocar a borda deixava o Envoy na borda velha; agora a recriação é uma só e fica marcada até acontecer (BK-CP73).
- Em observação, a borda tirava brotli e zstd de todo pedido da rota; agora só de páginas e scripts que ela lê (BK-CP34). Os relatórios e o inventário guardavam o caminho inteiro; agora sem `;jsessionid` e com segmentos que parecem token trocados por `:token` (BK-CP22).
- `auto -propose` aplicava a lista da central mesmo assim; agora só propõe (BK-CP86).
- Página com `eval` relatado pelo navegador não é promovida sozinha (BK-CP82). Postura que o gate ainda não escreveu não conta como ataque (BK-CP83, ST-1160).
- A leitura das páginas tem teto de memória e não atrasa a resposta (BK-CP47, ST-1159). Duas escritas no repositório ao mesmo tempo não se atropelam (BK-CP56, ST-1158).
- Relatório recusado vira contagem por minuto: uma enxurrada enchia o log e empurrava para fora o que foi aprendido (BK-CP24). O endereço de relatórios tem balde próprio e não gasta o limite por IP de quem navega (BK-CP21).

### Adicionado (suporte remoto na instalação padrão, branch `feat/suporte-remoto-padrao`)

- A tela "Suporte remoto" vem pronta: o pacote assinado da ponte vai dentro do pacote do operador, e o administrador só gera o link e roda um comando, já com a identidade da release preenchida. A ponte roda como root e por isso nunca é instalada nem ligada sozinha; a tela diz isso enquanto ela não existe (BK-RSUP19, ST-1154, ST-1155). `POSSESSIO_REMOTE_SUPPORT=off` no `host.env` tira a tela e para uma ponte já instalada.

### Corrigido (suporte remoto, branch `feat/suporte-remoto-padrao`)

- O instalador da ponte procurava um grupo `possessio` que a instalação padrão não cria, e a unidade saía com `-socket-group` vazio: a ponte não subia. O padrão passa a ser a conta da console no contêiner (65532).
- Um túnel que não abre aparece na console com o motivo (falta do `cloudflared` ou de saída HTTPS) em vez de um erro genérico, e o instalador da ponte avisa quando o `cloudflared` falta.
- A versão instalada em `/opt/possessio/<versão>` não levava a pasta `remote-support/` (nem pelo instalador nem pela atualização), e a tela dizia `no_package` sempre: as duas cópias passam a levá-la, e a pasta vazia criada no lugar nasce 0755 para a console ler.
- O comando que a tela mostra roda o instalador do root que veio na pilha assinada, e do download só usa o `install.json` (`--token`), que sai da pasta depois de instalado; a identidade e o emissor do assinante são os do `host.env`, e um valor diferente vindo da console é recusado. O instalador copia o pacote uma vez antes de conferir a assinatura.

### Adicionado (história do aparelho na instalação padrão, branch `feat/historico-padrao`)

- A pilha de produção sobe o `possessio-history` por padrão: a tela "História do aparelho" e a conferência da cadeia funcionam desde a primeira subida, também em quem só atualiza. O serviço não tem rede, lê os logs só para leitura e usa a imagem da telemetria; o `service-setup.sh` cria as chaves e o `history.json` uma vez (BK-DH21, ST-1151, ST-1152). `POSSESSIO_HISTORY=off` no `host.env` desliga.
- Unidade `possessio-edge-log`: cópia da linha por pedido da borda para a história, com giro e limpeza de um dia (BK-DH22, ST-1153). A linha da borda ganha `duration`, `bytes_in`, `bytes_out` e `peer_cert`; um `envoy.yaml` já gerado recebe os campos no próximo `apps.sh apply`.
- A tela lista também os últimos sujeitos vistos: em observação quase nenhum pedido gera alerta, e ela parecia vazia.
- A conta de memória do instalador passa de 7,25 para 7,38 GiB (11,38 GiB com o Keycloak).

### Corrigido (história do aparelho, branch `feat/historico-padrao`)

- A linha da borda de um pedido sem certificado de cliente (`"peer_cert": null`) era recusada inteira, e a entrada ficava sem status, latência e endereço.
- Ao reabrir, a história respeita `max_memory_entries`; antes carregava a trilha inteira. A limpeza por minuto não relê mais todos os pacotes congelados, e a console lê a trilha uma vez só por consulta.
- O feed do gate guarda uma rotação antiga; antes as rotações se acumulavam no disco sem limite.

### Corrigido (cadastro na instalação em contêineres, BK-CD74, branch `fix/pacote-sql`)

- O `deploy/sql` não ia no pacote e nada criava o papel `possessio_gate`: o banco `possessio` nascia vazio e o gate recusava por `unavailable.REGISTRY`. O pacote traz `gate-read-side.sql` e o `start.sh` o aplica depois de toda subida (idempotente, numa transação, pelo superusuário local no socket), com a senha do papel do arquivo `postgres-gate-password` pela entrada do `psql`. Falha é falha da subida. Ameaça ST-1170.

### Corrigido (certificados internos, branch `fix/renovar-certificados-internos`)

- Os certificados internos de todos os serviços (borda, WAF, gate, Redis, PostgreSQL, coletor, Keycloak, console, telemetria, Vault local) se renovam a menos de 30 dias do fim, todo dia e a cada subida. Antes venciam 365 dias depois da instalação e a pilha parava. A chave não muda, então o pin do coletor que os sensores conferem continua valendo (BK-CR01, BK-CR02, ST-1147, ST-1148).
- Só reinicia ou recarrega quem precisa, um por vez, com a borda por último; o que falhar fica pendente e é tentado de novo (BK-CR03). Efeito: alguns segundos sem a borda cerca de uma vez por ano, e o reinício do Redis encerra as sessões de aplicação.
- A CA interna vale 10 anos nas instalações novas; a console e o `install.sh check` avisam a 90 dias do fim, e abaixo de 30 ela é estendida com a mesma chave (BK-CR04). `certs.sh rotate-ca --yes` troca a CA e reemite tudo, com volta automática (BK-CR06, BK-CR07, ST-1149).
- O timer da renovação e a cópia do Tetragon chegam também a quem só atualiza: o `start.sh` instala as unidades que faltam (`units.sh`, BK-CR05). `possessio-certs.timer` substitui `possessio-telemetry-renew.timer`.
- O `start.sh` recusa o Compose v1, que ignora `replicas: 0` e subiria a telemetria com `POSSESSIO_TELEMETRY=off`. O instalador já exigia o Compose 2.20 (BK-CD12).
### Corrigido (aplicação no próprio host da proteção, BK-CD73, branch `fix/instalador-aviso-firewall`)

- Uma aplicação protegida que roda no mesmo servidor da proteção ficava atrás do firewall que o instalador liga: a borda respondia 502 e nada avisava. O assistente (depois de subir a pilha) e o `apps.sh apply` acham o destino neste host (endereço de interface, gateway de rede Docker ou o nome do host), aplicam no `ufw` ou no `firewalld` a regra restrita à faixa IPv4 da rede que sai para a aplicação e à porta dela, e dizem qual regra aplicaram. `POSSESSIO_HOST_FW=off` no `host.env` só mostra a regra; `apps.sh host-fw ARQ` mostra sem mudar nada. Destino `127.0.0.1` é apontado como o próprio contêiner. Ameaça ST-1150.

### Adicionado (limite de upload por aplicação na console, branch `feat/limite-upload-console`)

- O limite de corpo (upload) é ajustável por aplicação na tela "Aplicações protegidas" da console: de 1 a 1024 KiB, padrão 64 KiB, escrito no `apps.env` como `POSSESSIO_APP_n_BODY_LIMIT` (bytes). A console confere o valor (fora da faixa é recusado com a faixa na mensagem), mostra em texto o custo (tempo do WAF para texto e para arquivo no limite, saldo do gate, buffer e streams HTTP/2 da borda) e avisa quando texto perto do limite recebe 504. Cada troca vira uma linha `apps_body_limit` na trilha. Quem aplica é o admin, com `apps.sh apply`; a console não escreve na borda (BK-UL01..UL07).
- O mesmo número chega a todas as camadas, e acima dele a resposta é 413 em todas. Envoy: buffer e rota de 413 por host virtual, corpo inteiro ao gate por rota sem corpo parcial, ouvinte e janela do HTTP/2 no maior limite, com menos streams por conexão (streams × janela ≤ 8 MiB). WAF: limite de cada pedido pelo metadado do stream, falha fechada em 64 KiB. Gate: `bodyLimit` na rota, 413 `request.BODY_TOO_LARGE` em todo modo, e saldo de inspeção que cresce com os bytes recebidos (no máximo 4x em 1 MiB). Relay: `-body-limit`, e em `block` o corpo acima do limite agora recebe 413 em vez de 403. Aplicação sem a chave gera configuração idêntica à de antes.
- Teto duro de 1 MiB: é o buffer padrão do Envoy por conexão, o WAF lê um multipart binário de 1 MiB em uns 30 ms, e o custo do gate por byte recebido nunca passa do de um corpo de 64 KiB. Ameaças ST-1121 a ST-1123; laboratório em `deploy/lab/body-limit/`.

### Adicionado (chave da OpenAI nos assistentes, BK-LLM44, branch `feat/wizard-openai-key`)

- O instalador pede a chave da API da OpenAI na etapa 5, sem eco e opcional, e liga a conselheira de IA depois que a pilha sobe, com o padrão `advisor-openai.json` (rotas caras e resumo, só formas, tetos de tokens e de valor). Sem terminal, `POSSESSIO_OPENAI_KEY_FILE` aponta o arquivo com a chave.
- O assistente de configuração da console ganha o passo "Chave da OpenAI": pergunta se é para usar e entrega os comandos; a chave continua sendo digitada só no servidor.
- `advisor.sh key` aceita `--optional` e chave vinda de arquivo sem quebra de linha no fim.

### Adicionado (telemetria e SIEM na instalação padrão, branch `feat/telemetria-padrao`)

- A instalação padrão sobe o `possessio-telemetry` e conecta a console a ele: a tela SIEM funciona sem configuração à mão, e nada sai do servidor até o operador cadastrar um destino. API de gestão só numa rede interna com a console, com mTLS; saída para o SIEM numa rede própria (BK-T83, ST-1141).
- `telemetry-setup.sh` cria uma vez os certificados (CA interna), a chave de pseudônimo, a chave composta da trilha (com a imagem já verificada) e o `telemetry.json`. Instalação existente ganha tudo na primeira subida da versão nova. Sem como criar, ou com `POSSESSIO_TELEMETRY=off` no `host.env`, a pilha sobe sem telemetria, com aviso (BK-T84, ST-1143).
- Referência `secret:<nome>` na telemetria: lê `/run/secrets/<nome>`, com nome fechado e preso à pasta; destinos SIEM só alcançam `siem-*` (BK-T82, ST-1140).
- Leitura dos logs seguidos em partes de até 4 MiB: a primeira subida num servidor com log grande não estoura a memória (BK-T76, ST-1142).
- Reinício da telemetria não repete nem pula eventos: posição de cada log em `cursors.json`, com rotação e truncamento reconhecidos (BK-T85, ST-1144).
- Tetragon do servidor, sem Kubernetes, vai ao SIEM: a unidade `possessio-tetragon-log` copia só os eventos da suíte, e o componente vem do nome do binário (BK-T86, ST-1146).
- Certificados da telemetria e do cliente da console renovados a menos de 30 dias do fim, por timer diário e a cada subida, sem reiniciar serviço (BK-T87, ST-1145).
- A conta de memória do instalador passa de 7 para 7,25 GiB (11,25 GiB com o Keycloak); a telemetria não ganha cópia no canário.

### Adicionado (backup automático, S-0072, BK-BKP01..BKP30, branch `feat/backup-config`)

- De hora em hora, sem parar a pilha, o servidor copia a configuração, as chaves, o estado da console, o banco (aparelhos cadastrados, revogações e sessões guardadas) e o Vault local se algo mudou ou se passaram 24 h. Cópias cifradas (HPKE MLKEM768-X25519) para uma chave de recuperação guardada fora do servidor e assinadas (ML-DSA-65 + Ed25519); ficam as 24 mais novas, 30 diárias e 12 mensais; segunda pasta opcional em outro disco.
- Trilha de auditoria e logs em segmentos incrementais cifrados: trilha por 400 dias, logs por 30 dias ou 2048 MB. Cada parte tem liga e desliga e limites em `backup.sh settings`; tudo vem ligado.
- As chaves do backup são criadas na instalação, com ou sem systemd; o assistente não segue sem elas, mostra a de recuperação no fim e a apaga do servidor depois que o operador a cola de volta.
- `deploy/container/backup.sh`: `init`, `run`, `status`, `key-saved`, `settings`, `verify`, `restore`, `logs`, `new-key`, `enable`, `disable`, sobre o `possessio-ops backup`. A restauração mostra o plano, copia o estado atual, para a pilha, grava e sobe. No mesmo servidor o banco e o Vault só voltam com `--with-data`, porque dados antigos desfazem cadastros e revogações; banco vazio volta sozinho. Banco, senhas e arquivos mudam juntos: se um passo falha, os anteriores são desfeitos.
- Console: tela "Backup" com a situação de cada parte, aviso em toda tela quando uma cópia falha ou falta, e download de uma cópia cifrada por administrador, com registro na trilha.
- Fora da cópia: a memória do Redis, a saída dos contêineres no journal e as gravações do suporte remoto.
- `update.sh fetch` guarda o `bin/` do pacote junto da versão nova.
- `start.sh --down` para a pilha mesmo sem o certificado do coletor; sem isso a restauração não começava quando os certificados tinham se perdido. Para subir, a recusa continua.

### Corrigido (limites do piloto, branch `fix/limites-piloto`)

- Upload binário de até 64 KiB (65 536 bytes, inclusive) passa na borda e no gate em todos os modos; acima disso é 413 em todas as camadas. A busca de tokens do gate aplica as decodificações de texto a cada trecho de bytes de texto, então um binário de 64 KiB custa uns 10 passos por byte em vez de estourar o orçamento (`TOO_LARGE_TO_INSPECT`), e um token escondido no meio do binário continua achado (ST-1095).
- O adaptador inspeciona o corpo de exatamente 64 KiB quando o `content-length` confere; o Envoy (produção, mTLS, laboratórios) segura o corpo inteiro de 64 KiB em HTTP/1.1 (`per_connection_buffer_limit_bytes` do ouvinte em 65 536; o teto antigo de 32 KiB vinha do mínimo entre o limite do pedido e o da conexão). Efeito colateral: corpos de texto maiores chegam ao WAF e custam mais a ele (ST-1097, segue aberta).
- Em `monitor` e `off`, o sujeito de um token cuja assinatura foi recusada de vez não vai mais ao cadastro de aparelhos, no `Authorization` ou fora dele, e a resposta é a mesma com ou sem aparelho em todos os modos. No máximo 64 tokens distintos fora do `Authorization` têm a assinatura conferida por pedido; mais que isso é `request.TOO_MANY_TOKENS` (ST-1120; Lean: `forged_subject_not_consulted`, `forged_subject_device_irrelevant`).

### Corrigido (teste prático da v0.1.17 numa VM nova)

- Um executável novo ou alterado na pasta web (`web_executable_change`) passa a ser alarme no coletor: a console conta o servidor como "com alarme" em vez de mostrar só um evento.
- O assistente deixa o serviço `possessio-stack` ativo depois de subir a pilha. Antes ele ficava parado, e o `systemctl stop possessio-stack` do backup não parava nada (o PostgreSQL era copiado com a pilha de pé).
- O `install.sh check` reconhece as portas 8443 e 9443 publicadas por contêiner da própria pilha e não as acusa mais como bloqueio numa máquina já instalada.

### Adicionado (páginas da passkey e cadastro por senha)

- O gate serve as páginas da passkey com a marca da aplicação, em quatro idiomas, em `/.possessio/ui/` e `/.possessio/passkey.js`, com CSP sem script inline. O `possessio-gate` monta o re-onboarding pelo `POSSESSIO_REONBOARD_CONFIG`.
- Pontos de login além do principal (API, outro formulário) são declarados e cruzados com a passkey; os não declarados são registrados e, em `paranoia` ou com o aparelho preso, recusados.
- Cadastro por login e senha da aplicação (`enroll: password`), sem código por e-mail, só para a primeira passkey da conta: conta que já tem passkey volta ao código por e-mail ou é recusada, e diretório ou registro fora do ar recusa (BK-O95, ST-1110, ST-1111). Em `paranoia` vale sempre o código por e-mail. O modo fica desligado por padrão (`email`) e, ligado, o gate registra o aviso de risco Alto na partida e na trilha (`enroll_password_on`).
- Diretório por API HTTPS (TLS verificado, sem redirecionamento, resposta limitada e JSON estrito) e registro das passkeys em arquivo.

### Adicionado (P-384 e agilidade criptográfica, S-0064, branch `feat/p384-agilidade`)

- Testes que faltavam da S-0064: `check-cert-curves.sh` com CA RSA abaixo e acima de 3072 bits, CA P-521 e CA de chave desconhecida (recusada); o wizard confere o certificado público com `--borda-publica` e gera o autoassinado de teste em P-384; no navegador, sessão P-256 aberta antes da troca segue assinando ES256 e o próximo login passa a P-384 (ST-904); ST-906, ST-907, ST-909 e ST-910 citados pelos testes que os provam.
- DPoP aceita ES384 (P-384, SHA-384, assinatura de 96 bytes) ao lado de ES256 no gate, na matrícula, no servidor Go e no JVM. O `alg` fixa a curva; coordenadas canônicas de 48 bytes; token preso a chave P-384 não aceita prova P-256. Lista por configuração: `dpop.algs` no gate (padrão `ES384 ES256`), `algs` no builder do validador JVM. ML-DSA-65 (`kty: AKP`) só quando listado, com limite de prova de 12 KiB só então. Cada decisão grava `dpop_alg`.
- `deploy/hardening/check-cert-curves.sh`: confere as cadeias TLS; CA P-256 avisa e, com `--borda-publica`, é recusada a partir do corte do Chrome (constante `cutoff`, fonte no script); o `wizard.sh` roda a checagem com `--borda-publica` no certificado público (`POSSESSIO_TLS=files`). CA privada ou interna só avisa.
- Matrícula aceita CSR P-384 com ecdsa-with-SHA384; mistura de curva e hash é `BAD_CSR`.
- Bundle do plano de controle: `signatureAlgs` no piso (padrão `ES384 ES256`); a composta ML-DSA-65 + Ed25519 da S-0057 só entra pela lista, e lista só com ela recusa assinatura clássica, inclusive de chave delegada.
- SDKs: web em P-384 por padrão (`WebSession({ curve: "P-256" })` por escolha, com aviso no console); Android em P-384 no TEE por padrão (`EcCurve`, `AndroidKeyStoreKeys.createDPoPKey(curve = EcCurve.P256)` por escolha, com aviso no log, para usar o StrongBox); iOS segue com a chave P-256 no Secure Enclave, e `SoftwareP384SigningKey` e o CSR P-384 ficam disponíveis com aviso. As chaves do mTLS seguem P-256 por padrão.
- Especificação `spec/suite/crypto-agility.md` (regras BK-CA01..CA08, inventário, plano de transição, limites dos fornecedores), ADR S-0064, ameaças ST-900 a ST-911, modelo Lean `CryptoAgility`, vetor `p384` em `spec/vectors`.

### Alterado (atualização, S-0064)

- `WWW-Authenticate` passa de `algs="ES256"` para `algs="ES384 ES256"`. Cliente que compara o texto exato precisa aceitar a lista.
- CAs e certificados de servidor gerados pela CLI (`LabPki`), pelo `lab-ca.sh`, pelo instalador (autoassinado e Vault local), pelo `tools/edge/validate.sh` e pelo SPIRE (`ec-p384`) passam a P-384 com SHA-384. O aparelho de exemplo e a chave de asserção seguem P-256.
- Pendente: asserção Possessio-Context e chaves do KMS em ES384 (depois de `feat/fapi2-conformidade`), grupos TLS da borda (S-0057), assinador Java do bundle.

### Adicionado (aprendizado corroborado do modelo positivo, S-0071, BK-PM20..PM28, branch `feat/aprendizado-rastreavel`)

- Modelo positivo: aprendizado corroborado por fonte (`positive-learn -item-sources k`), retirada de fonte por reconstrução (`-retract`), aparelho como fonte (`-source device`) e modelo preso à versão da aplicação (`-app-version`, `positive-app-version`); o padrão continua a união. Spec em `spec/suite/positive-model.md` §8 (com par pt-BR), decisão S-0071, ameaças ST-1100 a ST-1102, `formal/PossessioFormal/Suite/Corroborate.lean`, medição em `go/waf/positive/labpoison`.

### Corrigido (conselheira LLM, achados do CodeQL)

- Status e código HTTP lidos dos logs só valem de 0 a 999, e os inteiros do esquema da resposta só dentro do intervalo de int32: nada estoura `int` em plataforma de 32 bits (go/incorrect-integer-conversion em `advisor/routes.go` e `advisor/schema.go`). Fora do intervalo, a linha do log de rotas é ignorada e o código fica 0.

### Corrigido (fence nos níveis legados)

- `possessio-fence` volta a compilar nos níveis legados (Linux com Go 1.23, Windows com Go 1.20), que não têm `os.Root`: o pacote da release v0.1.15 parava nessa etapa. Com Go 1.25 ou mais novo o diretório de estado segue aberto por `os.Root`; nos legados, só nomes simples dentro dele e nenhum link.

### Alterado (ordem de força do `require` provada em Lean, S-0063)

- Plano de controle: trocar `dbsc-or-dpop` por `mtls` ou `dpop-or-mtls` numa rota passa a contar como afrouxamento e pede a segunda assinatura; esses valores aceitam token preso ao certificado sem DPoP nem sessão. Um valor de `require` que o esquema não conhece deixa de ser tratado como ao menos tão forte que `dbsc-or-dpop`.
- `formal/PossessioFormal/Suite/RequireOrder.lean` prova a ordem (ao menos tão forte = não aceita nada que o valor anterior recusava); `go/cpsync/require_order_model_test.go` confere `stronger()` contra as observações do modelo em `spec/contract/require-order-observations.json`.

### Corrigido (token de isca com uma só grafia)

- `go/decoy`: `Verify` recusa o token cuja última letra não é a que o `Mint` escreve. Os 16 bytes ocupam 26 letras com 2 bits de sobra, e antes as quatro grafias da última letra eram aceitas como o mesmo token; um teste trocava letras por `a` ou `b` e passava ou falhava conforme a chave. Sem efeito sobre quem recebe a isca: as quatro grafias já levavam ao mesmo registro.

### Adicionado (instalador alcança sozinho os pré-requisitos)

- `deploy/container/base-install.sh`: sem Shirudo nem Tetragon, o `install.sh prepare` e o assistente instalam o Tetragon 1.8.0 pelo pacote oficial da release (SHA-256 fixado, sem rodar o script baixado), ligam o serviço e esperam o agente. Antes, conferem os requisitos mínimos (CPU, kernel 5.4+ ou 4.18 do Enterprise Linux 8, BTF, eBPF, lockdown, systemd, espaço); faltando algum, param e listam cada um. O Shirudo presente é usado no lugar; ele não é instalado por script (BK-PB13..PB15).
- `deploy/container/fail2ban-install.sh`: fail2ban obrigatório, instalado dos pacotes da distribuição (EPEL no Enterprise Linux), com a jail do SSH pelo journal; o `install.sh apply` liga a jail da borda com o `ban.env` padrão (bloqueio local, Cloudflare desligada). O token da Cloudflare continua opcional e nunca é pedido pelo instalador (BK-BAN30..BAN32).
- `install.sh check`: confere as saídas HTTPS de que a instalação e as imagens precisam e aponta a página `docs/network-egress.md`; portas 8443 e 9443 ocupadas por outro programa bloqueiam; o relatório termina com a lista dos requisitos mínimos não atingidos (BK-CD70..CD72).
- `docs/network-egress.md`: liberações de saída no firewall do cliente (host, porta e para quê), separadas em instalação, atualização automática e integrações opcionais.

### Corrigido (achados do CodeQL e do gosec)

- `go/gate`: a conexão ao Redis só segue para endereços resolvidos do nome configurado (gosec G704); dois mapas de cabeçalhos sem dica de tamanho e uma faixa conferida antes de somar ao tamanho de um buffer (CodeQL `go/allocation-size-overflow`).
- Teste do sensor monta o JSON só com bytes do codificador (CodeQL `go/unsafe-quoting`); `tools/release/codeql-accepted.json` sem entradas que não casavam mais com nada.

### Adicionado (teste público da recuperação depois de cadastro hostil)

- `go/gate`: `TestRecoveryAfterHostileFirstEnrollment` exercita, com o serviço de matrícula, o cadastro e o gate reais (só a CA é de teste), o procedimento de `docs/server-requirements.md` para quem teve um aparelho cadastrado antes por quem tinha a senha: o dano em observação, a revogação que tira o invasor da rota de aparelho, a recusa de nova matrícula sem o passo a mais (e da chave revogada mesmo com ele) e a matrícula do dono com o passo a mais. A documentação, nas quatro línguas, aponta para ele.

### Alterado (suporte remoto, sem #nosec)

- `go/rsupport`: a ponte só roda programa conferido (`cloudflared`, `useradd`, `visudo`, o shell): caminho absoluto ou nome nos diretórios fixos de sistema (o `PATH` do ambiente não conta), arquivo executável de root ou do próprio processo, que grupo e outros não gravam, num diretório que eles também não gravam. Argumentos sem shell.
- Arquivos de estado (chave, gravações, `history.jsonl`) e os que o administrador passa ao `verify` são abertos pelo diretório (`os.Root`): link para fora é recusado.
- A chave pública das gravações é criada 0600; a regra do sudo, 0400; o diretório pai da home de suporte tem de existir (a ponte não o cria mais como root).
- O campo `client_key` do estado e do histórico passa a se chamar `client_fingerprint`: é a impressão digital da chave, não a chave.
- Os 20 `#nosec` do ramo saíram; nenhum entrou na linha de base.

### Corrigido (suporte remoto, achados de gosec, staticcheck e errcheck)

- `go/rsupport`: a autenticação SSH da ponte decide pelo que o handshake devolve. O `PublicKeyCallback` não guarda estado e devolve nas `Permissions` a impressão digital da chave aceita; a conexão só segue se ela for a chave do cliente da sessão e se a sessão ainda tiver essa chave. As recusas são contadas e registradas pelo `AuthLogCallback` (contam tentativas, não chaves distintas).
- `go/console`: a console só chama na ponte os pontos que conhece (`bridgeURL`), com a query à parte; um caminho de fora é recusado antes de discar.
- Testes: depois de encerrar ou revogar, o comando em curso tem de terminar com erro; scripts falsos nascem 0600 e ganham o bit de execução pelo `os.Root`.

### Adicionado (suporte remoto: baixa uma vez, acesso por chamado, S-0069, BK-RSUP14..RSUP18, branch `feat/suporte-remoto-link`)

- Console: "Pacote da ponte (baixa uma vez)". Só admin com entrada pela passkey de menos de 10 minutos gera um link de download de uso único (5, 15 por padrão ou 60 min) em `/rs-pkg/<segredo>`; o link é gasto e escrito na trilha antes de sair o primeiro byte, e uma segunda tentativa, um link vencido ou desconhecido dá 410/404, também na trilha. O pacote leva a ponte e o instalador assinados pela release e o token de instalação desta instância (`install.json`, 0600); a console guarda só o hash do token. Tabela de instalações com quem gerou, quem baixou (IP, `X-Forwarded-For`, agente, quando), códigos emitidos e botão Revogar instalação.
- Acesso por chamado: ligar o suporte remoto pede o número do chamado e a janela do código de acesso (5, 15 por padrão, 30 ou 60 min). A console assina com Ed25519 uma autorização presa à instalação, ao chamado, à sessão, à chave colada, ao nível e à duração, com nonce de uso único; a ponte confere cada campo e encerra a sessão como `code_expired` se ninguém entrar na janela. Expirou, o admin liga de novo; nada é baixado de novo. A console prende a instalação à primeira máquina que a usou e recusa token que não confere.
- Revogação: a ponte grava `install.revoked`, encerra a sessão aberta (`install_revoked`) e recusa qualquer início, também depois de reiniciar. Sem `install.json` a ponte não sobe (`-install`).
- MFA recente (`mfa_stale`) para gerar link e para ligar o suporte remoto; a tela pede a passkey de novo e repete o passo. Entrada pela empresa não conta.
- Release: `deploy/remote-support/bundle.sh` monta `possessio-remote-support-<versão>.tar.gz` (ponte linux amd64/arm64, unidade systemd, `SHA256SUMS`), assinado com cosign junto com `possessio-remote-support-install.sh`; o instalador confere a assinatura (keyless da release ou `--key`) e o `SHA256SUMS` antes de instalar. `possessio-console`: `-remote-support-state`, `-remote-support-pkg-dir`. Estado (`remote-support-installs.json`) no pacote de suporte.
- Spec em `spec/suite/console.md` §4d (com par pt-BR), S-0069 e protocolo atualizados, ameaças ST-1078, ST-1079 e ST-1084 a ST-1089, guia `docs/remote-support.md` (com par pt-BR).

### Adicionado (suporte remoto, S-0069, BK-RSUP01..RSUP13, branch `feat/suporte-remoto`)

- Console: tela "Suporte remoto" (Auditoria e integração). Um admin cola a chave `ssh-ed25519` que o suporte enviou, escreve o motivo, escolhe duração (30 min a 8 h, prorrogável de 30 em 30 min) e nível (total, ajustes, só leitura) e aceita que trechos de log podem passar por uma IA; recebe o comando de acesso com a impressão da host key. Aba ao vivo com comandos, saída, pedidos e decisões; botões Encerrar, +30 min, mudar nível, responder pedido e Revogar elevação. Cada passo na trilha `console.remote_support.*`.
- Elevação temporária dentro da sessão: em ajustes e só leitura, um `sudo` recusado ou `possessio-elevate "<motivo>"` vira pedido; o admin aprova só o comando, libera sudo total por 15 min, 30 min ou até o fim da sessão, ou recusa. Nunca passa do fim da sessão; revogar ou vencer devolve a regra na hora e mata os comandos em execução; pedido sem resposta expira em 5 minutos.
- `possessio-support-bridge` (`go/rsupport`): servidor SSH embutido atrás de um WebSocket num caminho secreto de 128 bits, host key nova por sessão, troca de chaves `mlkem768x25519-sha256`/`curve25519-sha256`, só canais de sessão; conta temporária `possessio-support` com sudoers conferido pelo `visudo`; gravação asciicast com cada linha no disco antes de rodar, assinada com Ed25519 no fim (`verify`); túnel rápido do cloudflared sem conta, rota na borda ou local; fim por tempo, botão, console calada por 30 s, túnel caído ou SIGTERM, com limpeza em falha fechada.
- `possessio-console`: `-remote-support-socket`, `-remote-support-dir`. `golang.org/x/crypto` vira dependência direta e entra em `tools/ci/go-deps-allow.txt` junto com `golang.org/x/sys` (já importada por `go/ops/capacity`, antes marcada como indireta).
- Spec em `spec/suite/console.md` §4d (com par pt-BR), decisão S-0069, protocolo neutro em `spec/suite/remote-support-protocol.md`, ameaças ST-1060 a ST-1077, guia em `docs/remote-support.md` (com par pt-BR).
### Corrigido (conselheiro LLM, achados de staticcheck e gosec)

- `go/advisor`: a trilha e os eventos são acrescentados pelo `os.Root` do diretório de estado; um link no lugar do arquivo não leva a escrita para fora dele (`TestAppendLineStaysInStateDir`). Comentário de pacote, formas de comentário e índice da lista de engano sem conversão de inteiro; testes com modos 0600/0700 e leitura da spec pelo `os.Root`.

### Adicionado (LLM opcional como conselheira, S-0067, branch `spec/llm-advisor`)

- `go/advisor` e `possessio-advisor`: processo próprio no plano de controle, desligado por padrão e fora do caminho do pedido. Fala o formato de chat compatível com OpenAI com saída em esquema JSON fechado; perfil local por padrão, provedor externo só por funcionalidade, com host listado e HTTPS. Manda só formas por padrão, por um redator que falha fechado; trabalha em lote, com orçamento por dia e por mês, tetos fixos no código e cache por hash; a trilha guarda hashes.
- Nove subcomandos, todos gerando rascunho para os fluxos que já existem: `routes` (rotas caras pela estatística, útil sem LLM), `vpatch` (patch virtual reexecutado no Coraza contra o ataque e contra tráfego normal), `summary`, `positive-review`, `flow-review`, `contract-draft` (OpenAPI para contrato do guard em observação), `deceive-pool` (textos falsos do engano gerados fora do pedido), `vulns` (OSV e KEV com prazos), `lab-plan` (só em laboratório, com escopo assinado), `self-review` e `eval`.
- Telemetria: eventos `advisor.*` e entrada `inputs.advisor` no `possessio-telemetry` (BK-T81).
- Console: tela "Conselheira de IA" (BK-CO33) com predefinições OpenAI, servidor local e outro serviço compatível, modelo, nível de raciocínio, preços, tetos do servidor por dia, semana e mês e as funcionalidades; prepara o `advisor.json`, mostra se a chave existe, o gasto, o último lote e os rascunhos. A chave da API nunca passa pela console.
- `deploy/container/advisor.sh` (`key`, `apply`, `run`, `status`, `off`, `eval`): grava a chave sem eco em `/etc/possessio/secrets/advisor-api-key` (0400), confere e instala o `advisor.json`, liga o timer de hora em hora e roda a conselheira num contêiner descartável da imagem da telemetria, que passa a levar `/possessio-advisor`.
- Teto geral do servidor em dinheiro (dia, semana ISO e mês, somando as funcionalidades) e `reasoning_effort` no provedor; segredos por `secret:<nome>` em `/run/secrets`.
- Documentação `docs/llm-advisor.md` (com pt-BR).
- Spec `spec/suite/llm-advisor.md` (com par pt-BR), ADR S-0067, regras BK-LLM10..LLM43 e BK-CO33, ameaças ST-1000 a ST-1013.
### Adicionado (pacote de suporte, S-0068, BK-SUP01..SUP15, branch `feat/pacote-suporte`)

- Console: tela "Pacote de suporte" com um botão que baixa `AAAA-MM-DD_HH-MM_Possessio_vN.N.zip` com os principais logs da aplicação e da suíte (decisões do gate, WAF, recusas da borda, saída dos contêineres, sensores, trilhas, configuração em vigor) no período escolhido (1 hora a 7 dias). Segredos removidos e dados pessoais em pseudônimos do próprio pacote antes de compactar; `resumo.json` com recusas agrupadas por rota e motivo e pistas; `LEIA-ME.md` com guia e pergunta pronta para uma IA; `manifest.json` com hash de cada arquivo. Cada download vai para a trilha de auditoria com o hash do pacote. `go/console/support`.
- `possessio-console`: `-suite-version` (padrão `POSSESSIO_VERSION`), `-edge-log`, `-support-spool`, `-support-log nome=/caminho`.
- `deploy/container/support-spool.sh` e `possessio-support-spool.timer` (a cada 5 minutos, ligado pelo `install.sh apply --systemd`): copia a saída dos contêineres para a pasta que a console lê; o Compose de produção monta essa pasta e a das recusas da borda só para leitura.
- Spec em `spec/suite/console.md` §4c (com par pt-BR), decisão S-0068, ameaças ST-1040 a ST-1047.

### Corrigido (testes de certificado da decisão com a fonte declarada, S-0062)

- `go/gate`: os testes de decisão de certificado (`decision_table_test.go`, `decision_heldout_test.go`) declaram `CertificateSource` em cada caso, `xfcc` ou `header`; os que usam os fixtures sem `edge.certificateSource` mandam o certificado pela fonte padrão, RFC 9440 (`Client-Cert`). O que cada caso confere não muda.

### Adicionado (padrões abertos antes de mecanismos de um fabricante só, S-0062, branch `feat/padrao-aberto`)

- Gate: `edge.certificateSource` com `rfc9440` como padrão (`Client-Cert` e `Client-Cert-Chain` da RFC 9440, Byte Sequence estrita da RFC 8941, cadeia sem folha recusada, tamanho antes de decodificar), `xfcc` como adaptador opcional para Envoy, Istio e F5 Distributed Cloud, e `header` para o nginx. Uma fonte só; as outras são removidas para todo chamador e a ativa só é aceita da borda. Adaptadores (Envoy, nginx, Kong, callouts) seguem a mesma fonte.
- Especificação `spec/suite/open-standards.md` (regras BK-OS01..OS06 e BK-OS30, varredura de fabricante único), ADR S-0062, ameaças ST-860 a ST-866, teoremas Lean de fonte única no adaptador.

### Alterado (S-0062)

- Envoy e F5 XC: as configurações geradas por `possessio edge render` e as de laboratório declaram `certificateSource: xfcc` e removem `client-cert` e `client-cert-chain` vindos do cliente. Quem usa Envoy com XFCC sem declarar a fonte passa a receber `cert.MISSING` nas rotas de certificado (falha fechada).
- Atualização (mudança de configuração): a fonte do certificado deixa de ser deduzida dos cabeçalhos que chegam. Sem `edge.certificateSource`, só `xfccBy` faz a fonte ser `xfcc` e só `certificateHeader` faz ser `header`; quem recebe XFCC sem `xfccBy` (ou de um F5 XC, Istio ou Envoy configurado à mão) cai na RFC 9440, o certificado não é lido e a rota que o exige recusa com `cert.MISSING`, nunca passa sem ele. O gate avisa no log uma vez por cabeçalho (`a borda mandou o certificado em x-forwarded-client-cert, mas edge.certificateSource é rfc9440`). Antes de atualizar, declare `edge.certificateSource: xfcc` (borda com XFCC) ou `header` com `edge.certificateHeader` (nginx com cabeçalho próprio); `xfccBy` e `certificateHeader` juntos são recusados na carga. Teste: `TestXfccWithoutDeclaredSourceFailsClosedAndWarns`.
### Adicionado (fases de adoção 1 e 2, branch `feat/ssf-receptor`)

- Monitor do stream SSF: `silenceAlarmSeconds` e `verification` (pedido periódico de evento de verificação, SSF 1.0 §8.1.4) abrem e fecham o evento de auditoria `ssf-alarm` (BK-RV13, BK-RV14); ST-899 cai para baixo.
- Pacote `go/cookieflags`: acrescenta `Secure`, `HttpOnly` e `SameSite` que faltam nos `Set-Cookie` do legado, `observe` por padrão, caminho a caminho, exceções por cookie (S-0065, BK-CK01..CK08, ST-920..923). Ainda não ligado ao tráfego: entra no processador de resposta da CSP adaptativa (S-0054) quando ele chegar à main.

### Adicionado (sinais do provedor de identidade, problem details e VEX, branch `feat/ssf-receptor`)

- Receptor OpenID Shared Signals Framework 1.0 no gate, com eventos CAEP 1.0 e RISC 1.0, por push (RFC 8935, `POST /v1/ssf/push`) ou poll (RFC 8936), ligado por `POSSESSIO_SSF_CONFIG`. Sessão revogada, credencial comprometida, conta desativada e afins derrubam na próxima requisição os tokens emitidos antes do evento (401 `token.REVOKED`, `token.SESSION_REVOKED`, `token.ACCOUNT_DISABLED`). Marcas no mesmo Redis do cache de jti, o evento mais novo sempre vence, sub só em hash. Fecha o desvio de revogação do FAPI 2.0 (§5.3.4 item 3).
- `errors.format: "problem"`: negativas do próprio gate em RFC 9457 (`application/problem+json`), com o mesmo membro `error` de antes. Padrão continua `json`.
- Release publica `possessio-gate.openvex.json` (OpenVEX 0.2.0, do govulncheck) ao lado do SBOM, assinado.
- Especificação `spec/suite/ssf-signals.md`, regras BK-RV01..RV12, BK-PD01..PD02, BK-SC01, ameaças ST-890 a ST-899, emenda ao S-0063.

### Adicionado (saída OCSF para o SIEM, branch `feat/ocsf-siem`)

- Formato `ocsf` no destino syslog do `possessio-telemetry`: cada evento sai como objeto OCSF 1.10.0 em JSON. Decisão do gate como HTTP Activity (4002) com o perfil `security_control`, alarmes do WAF, sensor, fence, Tetragon e cadeias de auditoria como Detection Finding (2004), o resto como Base Event (0). Nada do evento limpo se perde: o que não tem campo OCSF fica em `unmapped`. Opção no console, regras BK-T90 a BK-T94, ameaças ST-887 a ST-889.

### Adicionado (perfil FAPI 2.0 e Open Finance Brasil no gate, S-0063, branch `feat/fapi2-conformidade`)

- Bloco `conformance` em `possessio-gate.json`: perfil `fapi2-sp` (FAPI 2.0 Security Profile, final) ou `ofb-fapi-br` (FAPI-BR v2.2.1) nos caminhos listados. Nesses caminhos a rota é sempre `enforce`, o token tem de estar preso ao remetente, o algoritmo é o do perfil, e o `x-fapi-interaction-id` é conferido, criado quando falta (FAPI 2.0) ou exigido (FAPI-BR) e devolvido na resposta. No FAPI-BR o token vive no máximo 900 s. Rota no caminho do perfil com exigência fraca ou em `monitor`/`off` recusa o arquivo e o bundle do sync.
- Exigências de rota `mtls` (token preso ao certificado, RFC 8705, sem DPoP) e `dpop-or-mtls` (um dos dois, nunca ao portador). O sync aceita as duas e as ordena: `mtls` e `dpop` não se comparam, `dpop-or-mtls` é mais fraca que cada uma.
- `token.algs`: lista branca de algoritmos do access token, agora com PS256 e EdDSA (Ed25519) além de RS256 e ES256 (padrão continua RS256 e ES256). O `alg` declarado no JWK passa a valer só para aquele algoritmo.
- Catálogo de conformidade: 13 cláusulas do FAPI 2.0, do FAPI-BR e do FAPI 1.0 Advanced (10 testadas, 2 desvios com próximo passo, 1 fora do gate). Especificação `spec/suite/fapi-profile.md`, ADR S-0063, ameaças ST-880 a ST-886, modelo Lean `FapiProfile` (18 teoremas; 367 no total).

### Adicionado (política de aparelho do re-onboarding, branch `feat/reonboard-postura`, S-0061 proposta)

- DBSC obrigatório para o navegador por padrão, também no `normal`. O navegador sem DBSC recebe a página de navegador não suportado servida pela Possessio, em en, pt-BR, es e zh, que pede para atualizar ou trocar de navegador ou usar o aplicativo oficial, antes de qualquer formulário; a API recebe `403 unsupported_browser`. O administrador pode desligar (`dbsc: off`), o que é afrouxar e exige a segunda assinatura local; em `paranoia` e com um aparelho, uma conta, o DBSC é exigido de qualquer forma.
- Um aparelho, uma conta (`deviceLock`: `off`, `under-attack`, `always`): a passkey somada à chave DBSC entra numa só conta; ligável sozinha ou só sob ataque; varredura das sessões vivas na ativação.
- Aparelho suspeito desviado para a zona de engano (S1, S3, S4, S6), também depois de login bem-sucedido; só a chave do atacante; liberação pela reverificação do dono, pelo operador ou em 24 h. `gatehost.WithDecoy` responde com o `deceive/zone`.
- Postura e política de aparelho no bundle do plano de controle (`policy.posture` com `lookbackDays` e `crsLevel`, `policy.reonboard`), aplicadas por `cpsync` `RunnerOptions.Reonboard` e `gatehost.Apply`; todo afrouxamento exige duas assinaturas, no sync e no motor. A tela de postura da console deixa de ser maquete.
- Conjunto de contas da passkey: login legado bem-sucedido grava a conta e o par aparelho-conta; aparelho novo da mesma passkey herda as contas e o dono recebe e-mail; ligação configurável por passkey, por aparelho ou pelos dois (`binding`); liberação humana por período (`grants`, até 90 dias e 20 contas, duas assinaturas, alarme sob ataque) e exceção por função de operador com step-up de 5 minutos; sob ataque só são presumidas as contas com login bem-sucedido há mais de 30 dias (`presumeDays`). O app nativo entra pelo aparelho da chave DPoP.
- Console: tela "Aparelhos, passkeys e contas" (lê a trilha do gate em pseudônimo e prepara liberações), ligação e presunção na tela de postura, confirmação explícita da presunção de 30 dias ao ligar a regra.
- Contrato OT-35..OT-46 (46 casos), ameaças ST-850..ST-859, Lean `Reonboard.lean`. O `cmd/possessio-gate` ainda não monta o motor.

### Alterado (possessio-fence, branch `fix/cx04-fence-root`)

- O diretório de estado do fence é aberto uma vez por `os.Root`: `audit.log`, `chain.json`, `state.json`, `cleared.json` e o pedido de clear são lidos e gravados por nome fixo dentro dele; um link que leva para fora dele não é seguido.
- A configuração (`-config`) e o comando a assinar (`sign --in`) são abertos pela pasta que os contém: um nome final que é link para fora dessa pasta passa a ser recusado. Quem apontava a configuração por um link assim aponta para o arquivo real.

### Corrigido (teste da sonda de capacidade que não rodava em lugar nenhum)

- `go/ops/capacity`: as sondas de sistema sem suporte saem da build tag `!linux && !darwin` para `probe_none.go`, e `Probe` passa por `probeWith`. O teste delas (`probe_none_test.go`) roda em linux e darwin, onde a CI roda; antes só compilava em outros sistemas e a lane go bloqueava o arquivo.

### Corrigido (mensagem de erro do Redis fora do padrão Go)

- `go/gate/redis.go`: o erro quando o nome do Redis não resolve para nenhum endereço começa em minúscula (staticcheck ST1005).

### Segurança (gate: leitura dos formatos alternativos)

- Melhora a detecção de credenciais em formatos alternativos.
- Limita o custo de inspeção por pedido: além dos bytes, a varredura conta os passos dos laços (3 milhões por pedido), e as buscas mais longas esperam vaga numa fila à parte; sem vaga em 100 ms o pedido recebe 503 `unavailable.BUSY`, falha fechada.
- Opção `gate.refuseUnseenBody`: recusa, em todo modo, o corpo que pode levar um token e que o gate não viu inteiro. Desligada por padrão.
- `deploy/lab/decoders`: confronto da leitura do gate com PHP, Node, Python e Java reais.
- Documentação: na configuração de referência do Envoy o corpo que chega ao gate é de até 32 KiB (buffer de conexão).

### Adicionado (gate: dono da sessão da aplicação, S-0070)

- Bloco opcional `appSessions` na configuração do gate: os cookies de sessão declarados ficam presos ao primeiro usuário que os apresenta com prova de posse, e depois só passam com a prova desse usuário. A regra só recusa; sem o bloco, nada muda. Detalhes em `spec/suite/app-session.md`.
- O guarda dos donos usa o Redis do gate: a ACL do usuário `possessio-gate` ganha `~possessio:appsess:*` e `+getex`. O instalador já grava a ACL nova; numa instalação existente, `start.sh` atualiza a ACL que o instalador gravou e recria o Redis. Uma ACL em outro formato fica como está, e com o bloco ligado o gate não sobe sem a permissão, com o que falta na mensagem. Redis fora do ar recusa os pedidos com sessão (`unavailable.SESSION_OWNERS`).

### Alterado (gate: orçamento de varredura por pedido)

- Mudança de comportamento: o trabalho de varredura de tokens fora do `Authorization` passa a ter um saldo único por pedido, de 768 KiB e 3 milhões de passos, dividido entre caminho, cabeçalhos e corpo e contando o recebido, o decodificado e testado e o lido em cada texto JSON. Antes eram 8 MiB por scanner, dois por pedido, e um pedido sem credencial montado para gastar tudo custava centenas de milissegundos de CPU (perto do timeout de 250 ms do `ext_authz`). Estourar o saldo continua sendo recusa `request.TOO_LARGE_TO_INSPECT`, falha fechada.
- O saldo foi calibrado no corpus legítimo (corpos de 62 a 256 KB com base64, formulário, JSON e binário, mais cabeçalhos comuns e cookie de sessão de 4 KB): o maior gasta 467.992 bytes e 2.072.341 passos, folga de 1,5x nos dois; nenhum cai no orçamento.
- A varredura não repete trabalho: uma sequência base64 já decodificada e um texto JSON já lido por `packed` não são tratados de novo. O teste diferencial `TestStrayScanDecisionsUnchanged` compara 611 pedidos (corpus legítimo, piores casos e 600 vetores com semente fixa) com as decisões gravadas: motivo, sujeitos, corpo não inspecionado e decisão do `Check` iguais; os vetores que a leitura nova passou a recusar estão marcados como ataque.

### Alterado (testes de custo do gate)

- O teste de custo do pedido sem credencial (R4-11) mede trabalho, não tempo de parede: os passos da varredura, no saldo do pedido, com teto de `maxRequestSteps` mais a folga de um texto. O número não depende da máquina nem da carga; com tempo de parede ia de 5 ms a 19 ms conforme a carga. Os pedidos legítimos do corpus usam no máximo 2/3 do saldo de passos.
- A varredura conta também os passos (iterações dos laços, inclusive os dos decodificadores). Um teste de escala exige que a mesma forma de pedido com 4 vezes o tamanho custe no máximo 4,5 vezes os passos e a memória alocada: um laço ou uma cópia quadrática numa camada reprova, sem relógio.

### Alterado (relay: resíduo da ST-772)

- `spec/suite/relay.md`: o resíduo da ST-772 passa de Baixo a Médio. A prova DPoP cobre método e caminho; query e corpo são os que a borda mostra ao gate.

### Corrigido (prova usada depois de uma recarga e escolha por host no sync, branch `fix/revisao-externa`)

- `go/server` e `go/gate`: a prova já usada fica guardada pelo maior prazo que a configuração aceita. Antes valia o prazo do momento, e uma recarga que aumentasse `dpop.maxAgeSeconds` ou `dpop.skewSeconds` deixava passar de novo uma prova já usada. Teste `TestUsedProofStaysUsedAcrossReload`.
- `go/gate`: quem usa a biblioteca sem informar o cache de provas passa a ter um só, pela vida do gate; antes cada recarga começava com um vazio. O serviço `possessio-gate` sempre informa o seu e não tinha esse defeito.
- **Muda a configuração aceita:** `dpop.maxAgeSeconds` vai de 1 a 300 e `dpop.skewSeconds` de 0 a 60. Fora disso o arquivo é recusado com `config.DPOP_WINDOW`, e a mensagem diz o valor lido e a faixa; os padrões (300 e 60) não mudam, e o instalador e `deploy/` só escrevem os padrões. Numa atualização com valor fora da faixa: na partida o gate não sobe (`não subo: configuração inválida`, saída 2) e a guarda de atualização volta à versão anterior; na recarga o gate mantém a última configuração válida e grava `config-alarm` na trilha. Teste `TestReloaderRefusesProofWindowOutOfRange`.
- `go/cpsync` e `java/cli`: a primeira rota da origem padrão, quando todas as outras são de outro host, passa a pedir a segunda assinatura. Ela muda a escolha por host e podia levar à rota padrão um pedido que antes caía numa rota mais estrita. Dois casos novos no contrato do sync.
- `go/battery`: `TestOneSignatureNeverLetsMoreThrough` confere a regra das duas assinaturas pelo efeito: sorteia mudanças de política, decide os mesmos pedidos com a antiga e a nova no gate, e falha se uma mudança aceita com uma assinatura deixar passar algo a mais.

### Corrigido (conversões apontadas pelo gosec G115 na busca de tokens)

- `go/gate/stray.go`: o teste de alfabeto base64 compara a runa direto, sem convertê-la em byte; o resultado é o mesmo para toda runa. Nos testes, `utf7Whole` monta os bytes com `binary.BigEndian.AppendUint16` e o corpo binário do teste de custo é gerado em `uint8`, com os mesmos bytes de antes.

### Corrigido (escolha por host depois de um bundle do sync, branch `fix/policy-origens`)

- `go/gate/policy.go`: o `ApplyPolicy` recalcula as origens declaradas com as rotas do bundle. Antes ficavam as do arquivo: com o arquivo de um app só e um bundle que trazia o app de outro host no mesmo caminho, o pedido ao host novo caía na escolha só por caminho e podia levar a rota do outro app (em `monitor`, sem prova). Teste `TestApplyPolicyRecomputesOrigins`.

### Segurança (identidade presa à marca no segundo salto, BK-RY15, branch `fix/relay-identidade`)

- O `possessio-relay` confere os cabeçalhos simples de identidade (`X-Possessio-User`, `-Device`, `-Mode`, `-Checks`) contra a marca assinada. Antes, uma borda tomada usava a marca válida de uma conta qualquer com o usuário de outra pessoa no cabeçalho, e a aplicação que lê esse cabeçalho acreditava.

### Segurança (token vinculado empacotado de um jeito que só o backend lia, BK-X3, branch `fix/gate-busca-de-tokens`)

- A busca do gate por tokens fora do `Authorization` deixava passar, em todo modo, um token vinculado empacotado em base64 de formas que PHP (`base64_decode`) e Node (`Buffer.from`) leem: com um caractere estranho no meio (`.`, `!`, `~`, e `-` no PHP), com um caractere a mais no fim, ou depois de um nome com oito ou mais separadores. Também passava em JSON UTF-7 sem o `-` final, que a RFC 2152 permite omitir. O mesmo valia para a senha do Basic em `monitor` e `off`. O gate lê cada valor (cabeçalho, cookie, query, formulário, texto JSON, credencial do Basic) também como esses decodificadores, nos quatro alinhamentos do base64 e sem limite de prefixos.
- Achado ao escrever testes para as mudanças semeadas no código que nenhum teste pegava. Custo: linear no tamanho do pedido e dentro do mesmo orçamento de trabalho; o trabalho de decodificação de um corpo legítimo fica abaixo de duas vezes o tamanho dele (`TestTolerantReadingWorkCeiling`) e nenhum vira recusa por orçamento. Nos corpos sem credencial de 62 a 256 KB de `BenchmarkStrayBodyLegitimateWorstCases`, o mais lento passa de cerca de 12 para cerca de 17 ms, e um base64 de texto de 256 KB cortado em `=` de cerca de 1,5 para cerca de 10 ms. O `Replacer` do alfabeto URL é montado uma vez e um valor sem caractere a pular não passa pela leitura tolerante.

### Adicionado (testes da decisão do gate, branch `fix/gate-busca-de-tokens`)

- `stray_lenient_test.go`, `stray_table_test.go` e `decision_table_test.go`: tabelas para as condições de `gate.go` e `stray.go` que uma mudança semeada alterava sem nenhum teste falhar (observação das decisões, motivos do certificado, módulos, limites de descompressão, `_method` em multipart, UTF-7, sujeitos de todo tipo).

### Adicionado (Docker Engine instalado sozinho quando falta, BK-CD12, branch `feat/docker-auto-install`)

- `deploy/container/docker-install.sh`: sem Docker, o `install.sh prepare` e o assistente instalam o Docker Engine e o plugin Compose do repositório oficial do Docker (`download.docker.com`) no Ubuntu 24.04 e no RHEL, Rocky e AlmaLinux 9, em amd64 e arm64, antes do hardening do `daemon.json`. A chave do repositório só entra no sistema depois que a impressão digital bate com a fixada; nada de script baixado (`get.docker.com`). Docker existente só é conferido: abaixo do Engine 20.10 ou do Compose 2.20, para com o motivo e o que atualizar, sem trocar. Podman, `containerd`, `runc` ou `docker.io` da distribuição param a instalação em vez de serem removidos. Outras distribuições seguem com a mensagem de sempre. `POSSESSIO_DOCKER_INSTALL=no` desliga.
- `install.sh check` sem Docker num sistema coberto aponta o `prepare`; o assistente não bloqueia na etapa 1 e instala na etapa 4.
- Testes: casos offline em `install.test.sh` (sistemas cobertos e não cobertos, Docker velho, sem Compose, Podman, dry-run com as impressões digitais) e `test/docker-install.real.sh`, que instala de verdade num contêiner privilegiado de cada sistema e recusa chave com outra impressão digital.

### Alterado (figuras só em inglês, branch `docs/visual-ingles`)

- Gráficos e animações do repositório ficam sempre em inglês. O README e o tour em português passam a usar as figuras de `docs/visual/en`, e a cópia traduzida em `docs/visual/pt-BR` sai.

### Adicionado (aviso de responsabilidade, branch `docs/aviso-responsabilidade`)

- `DISCLAIMER.md` (com pt-BR, es e zh-Hans): uso por conta e risco de quem instala, sem garantia e com limitação de responsabilidade como nas seções 15 e 16 da AGPL-3.0 e 7 e 8 da Apache-2.0, projeto gratuito de apoio à comunidade que a Under Protection pode atualizar ou mudar a qualquer momento; a licença prevalece sobre o aviso. README nos quatro idiomas aponta para ele no aviso de estado e na seção de licença.

### Adicionado (tour visual na documentação, branch `docs/visual-tour`)

- `docs/visual-tour.md` (com pt-BR, es e zh-Hans): mapa da suíte, diagrama do Escudo, onde cada peça roda, visão de blocos, animações do pedido atravessando as camadas e do re-onboarding com passkey, gráficos medidos (derrubada na camada 7, custo do gate, sinal de caminho, freio do engano, bateria ofensiva, laboratório da prova de conceito) e a nota qualitativa das 20 ameaças de IA. Figuras em inglês em `docs/visual/en` (padrão do repositório para todos os idiomas), SVG sem fonte nem script externo e GIF leve.
- README nos quatro idiomas: animação do pedido no topo e quadro da máquina mínima e recomendada (Ubuntu Server 24.04 LTS; 3 vCPU, 8 GB e 80 GB no mínimo; 4 vCPU, 16 GB e 120 GB recomendados).

### Segurança (byte de controle recusado sempre, BK-WAF67 e BK-L7-65, branch `fix/borda-byte-controle`)

- A borda recusa com 400 um byte de controle no `:path` antes de qualquer filtro, em qualquer modo do WAF e com o filtro do WAF removido: no caminho, todo controle C0 e DEL, cru, `%XX`, atrás de cadeias de `%25` e como `%u00XX`; na query, os mesmos sem TAB, LF e CR. Fecha o vetor da CVE-2026-141133 do nginx (`root`/`alias` montado de variável com NUL, `$document_root` devolvido com memória do worker) sem assinatura. Rota nova no bloco `early-routes` gerado pelo `possessio-l7`, levada à referência, ao modelo de produção, ao lab e a cada aplicação do `apps.sh`.
- O `possessio-waf` recusa com 400 (regra local 18060) byte de controle no caminho, na query, em nomes e valores de cabeçalho e no corpo de formulário ou JSON, antes do CRS e em `monitor` também; TAB, LF e CR de textarea passam na query, nos valores e no corpo; multipart e corpo binário não são lidos. Medido no Envoy 1.36.13: os codecs já recusam controles crus e o `normalize_path` recusa `%00` no caminho, mas `%00` na query, `%2500`, `%u0000` e os outros controles codificados passavam. Ameaça ST-769.
### Mudado (`golang.org/x/sys` direta, branch `fix/go-xsys-direto`)

- `golang.org/x/sys` passa de indireta a direta em `go/go.mod` (v0.50.0, sem mudar a versão), porque `ops/capacity` a importa; entra na lista `tools/ci/go-deps-allow.txt`.
### Corrigido (achados CodeQL de 450b0508, branch `fix/codeql-450b`)

- Aspas (go/unsafe-quoting): o braço status quo de `possessio-transicao` passa a ser gerado como dados (JSON, que o Envoy lê como YAML), sem colar valor entre aspas; `Content-Disposition` do perfil aprendido sai por `mime.FormatMediaType`; `quote` do perfil AppArmor escapa `"` e `\`.
- Conversão de inteiro (go/incorrect-integer-conversion): contagens do modelo positivo do WAF e da linha de aprendizado acima de 2^31 − 1 são recusadas em vez de truncadas; `decodeUTF8` do guard usa `utf8.DecodeRune`, igualmente estrito, e o `peek` do parser do guard devolve `(byte, ok)` em vez de converter para `int` com sentinela.
- Injeção em log (go/log-injection): `possessio-gate` passa os erros por `logSafe`, e `logf` do enroll neutraliza quebra de linha e controle no ponto único de saída.

### Adicionado (segundo salto `possessio-relay`, BK-RY10..RY40, branch `feat/salto-relay`)

- O gate prende o `Possessio-Context` também à query (`hq`) e ao corpo que viu inteiro (`bh`); `pcontext.CheckBinding` confere os dois.
- `go/relay` e `possessio-relay serve|check`: na frente de cada aplicação legada, só repassa pedido com marca do gate válida, presa a ele, de uso único e com checagens aprovadas, e tira a marca antes de repassar; `observe` registra o que recusaria num arquivo de observação, `block` só sobe com observação registrada que baste e só em rota `enforce`. Vai na imagem do gate; `possessio-gate jwks` dá a chave pública.
- `apps.sh` (`POSSESSIO_APP_n_RELAY`, `relay-lock`), `wizard.sh` e `start.sh` (`compose.relay.yaml`, `--gate-jwks`) põem um relay por aplicação, em observação por padrão; seccomp e AppArmor próprios (`possessio-relay`), aceitos pelo `check-edge-sandbox.sh`.
- Spec `spec/suite/relay.md` (com par pt-BR), ameaças ST-771 a ST-776.

### Adicionado (nome do agente de IA na zona de engano, S-0060, branch `feat/engano-identifica-ia`)

- Zona de engano: os indicadores ganham, só quando presentes, `tool` (rótulo de uma tabela fechada de ferramentas a partir do `User-Agent`, nunca o cabeçalho), `secretMask` (valor mascarado como os harnesses de agente fazem, sem guardar o texto) e `decoy`/`decoySame` (cabeçalho interno `possessio-deceive-decoy` do módulo de iscas: tipo e se voltou pela mesma sessão). Rótulo de fornecedor de IA conta a sessão como agente de LLM nas métricas. Linhas antigas iguais byte a byte; nenhuma isca nova, nenhum caminho de saída. A leitura do pedido na zona tem tempo-limite (15 s), para corpo enviado devagar não segurar a vaga. Teste comum com `go/decoy` mantém o nome do cabeçalho e os tipos iguais dos dois lados (esta branch entra depois da das iscas).
- Especificação `spec/suite/deceive-agent-id.md`, ADR S-0060, regras BK-AID01..AID05, ameaças ST-820 a ST-825.

### Adicionado (agentes de IA assinados, S-0058, branch `feat/agentes-assinados`)

- `go/botauth`: conferência de pedidos assinados por agentes de IA (Web Bot Auth, `draft-ietf-webbotauth-httpsig-protocol-01`, sobre RFC 9421): leitor estrito de Structured Fields, lista fechada de componentes (autoridade e `Signature-Agent` obrigatórios), teto de 5 min, uso único pelo cache de reuso do gate (na forma low-S, para a ECDSA trocada por `n−s` não passar de novo), chave buscada pelo par (endereço do agente, impressão) num arquivo local; Ed25519 e ECDSA P-256. Fuzz `FuzzCheck` e `FuzzParseDirectory`.
- Gate: bloco `agents` (`off` padrão, `observe`, `enforce` com `refuseRoutes` → `403 agent.REFUSED`). Roda depois do núcleo e das extensões e nunca afrouxa; agente conferido não cumpre exigência de rota. Log de decisão ganha `agent_status`, `agent` e `agent_reason` só nas linhas com assinatura de agente.
- `possessio-agents fetch`: monta o diretório local a partir dos endereços aprovados, só HTTPS, sem redirecionamento, só IP público (conferido na conexão), 64 KiB por agente; falha mantém o arquivo anterior. Entra na imagem do gate. O gate relê o arquivo a cada minuto e fica com o último bom.
- Especificação `spec/suite/bot-auth.md`, ADR S-0058, regras BK-WBA01..WBA10, ameaças ST-800 a ST-809.

### Adicionado (iscas ocultas nas páginas, S-0035, branch `feat/iscas-pagina`)

- `go/decoy` e `possessio-decoy`: a borda acrescenta quatro iscas a páginas HTML do legado (link escondido, rota falsa em comentário, campo oculto tentador e chave de acesso falsa), diferentes por cliente e por dia, reconhecidas sem estado por HMAC com a chave da instalação e com a marca de para quem foram emitidas (`page-insertion.md` §10, BK-Y10..Y17, BK-Y20..Y28). Só acréscimo, só `GET` 200 `text/html` com tamanho conhecido, `identity` ou `gzip`; o resto passa byte a byte. Sem script nem estilo inline: CSP e SRI intactos. O campo isca é tirado do formulário antes do legado.
- Liga em `enforce` por padrão (pessoas e aplicações legítimas não tocam em iscas): o disparo marca sessão, certificado e endereço e desvia ao deceive pelo cabeçalho interno da S-0027, com `possessio-deceive-decoy` para a zona saber qual isca foi tocada. Lista de exceção com responsável e validade. `observe` (registra sem desviar) e `off` continuam disponíveis no arquivo de modo.
- `possessio-decoylab`: laboratório sem contêiner com borda que conduz o ext_proc como o Envoy; alvo de fuzz `FuzzInject`. Nenhuma dependência nova (`golang.org/x/net` já era direta).

- Assistente da console: idiomas das aplicações para a isca do engano (múltipla escolha, nenhum marcado é `auto`); `sudo apps.sh deceive-langs LISTA` grava `POSSESSIO_DECEIVE_LANGS` no `host.env`, a mesma chave e formato do instalador (BK-CO31, BK-Z89).

### Adicionado (subdomínio isca, S-0066, branch `feat/isca-subdominio`)

- Subdomínio isca: um nome que nada aponta (`POSSESSIO_EDGE_TRAP_HOST` no apps.env) vira host virtual próprio da borda, sem WAF nem gate, levado à zona de engano (novo serviço opcional `possessio-trap`, `compose.trap.yaml`) ou a um 404 da própria borda (`POSSESSIO_EDGE_TRAP_MODE=static`). Cada pedido escreve uma linha `possessio-edge trap`; a jail `possessio-trap` (`POSSESSIO_BAN_TRAP=on`) dá desafio gerenciado na Cloudflare por 15 minutos, nunca bloqueio nem bloqueio local (BK-TRAP01..TRAP12, ST-960 a ST-973). O nome da isca é sugerido pelo nicho e idioma das aplicações: `cloudflare.sh trap suggest` lê as páginas delas a partir do servidor e descarta nomes que a zona já tem; a console mostra uma prévia pelos nomes das aplicações (BK-TRAP21, ST-974 a ST-977).
- `cloudflare.sh token trap` e `cloudflare.sh trap apply|status|off`: um registro A com proxy para a isca, com token de DNS próprio, só depois que a borda serve o nome; só o registro com a marca `possessio:trap` é trocado ou apagado. A console prepara o `cloudflare-trap.env` na tela Bloqueio de atacantes e mantém a isca em todas as telas que reescrevem o apps.env.

### Adicionado (arquivos sensíveis falsos, S-0066, branch `feat/atoleiro-arquivos`)

- Quem pede `/.git`, `/.env`, um dump `.sql`, um backup `.zip`/`.tar.gz`, uma chave SSH, `wp-config`, `.aws/credentials`, `.npmrc`, `.htpasswd` ou afins cai na mesma jaula do subdomínio isca, **antes do WAF, do gate e da aplicação** (`POSSESSIO_EDGE_SECRET_FILES=off|jail|notfound` no apps.env). A jaula entrega o que o caçador espera, só que falso, devagar e marcado: um `.git` que um git real reconstrói (`git fsck` passa), com um `.env` vazado no histórico, `.env`/nuvem/SSH/dumps/backups que abrem de verdade; cada credencial é um canary atribuível à sessão, nada real (faixas reservadas). Tetos de espera, gotejamento, bytes, tempo e arquivos por sessão. A mesma expressão de caminho no Go e no `apps.sh` (BK-TRAP13..TRAP20, ST-980 a ST-993).
- Bomba de compressão só de transporte, desligada por padrão (`POSSESSIO_DECEIVE_SQUEEZE_MIB`, 0 = desligado): resposta `Content-Encoding: gzip` de poucos KiB que incha até um teto fixo (padrão 8 MiB) só na memória de quem descomprime gzip sozinho; não recursiva, não grava em disco. Nenhuma bomba recursiva nem de disco (BK-TRAP22, ST-994 a ST-996).
- Credencial crackável e rastreável por atacante: as primeiras linhas do dump falso levam um `password_hash` PBKDF2-SHA256 de verdade (formato do Django) de uma senha "palavra de lista comum + sufixo de dígitos da sessão" — quebrável por wordlist mais máscara, mas única por atacante. Quem quebra e volta usando a senha contra a aplicação se identifica (`AttributeCracked`/`UsedCanary`), com pré-filtro que recusa palpites quaisquer. Só algumas linhas levam o hash caro (memoizado); desligável com `CrackRows=0`. O tempo de quebra é aproximado, depende do hardware, sem garantia (BK-TRAP23, ST-997 a ST-999).
- A senha crackável passa a 7 dígitos de sufixo por padrão (cerca de 3,2·10^8 candidatos) e o registro senha → sessão sobrevive a reinício: `possessio-trap` grava `crack-ledger.jsonl` no diretório de estado, recarrega e compacta no início, com validade `-crack-ttl` (`POSSESSIO_DECEIVE_CRACK_TTL`, padrão 90 dias).

### Console: assistente de primeira configuração (branch `feat/console-wizard`, S-0041)

- Assistente que abre sozinho para o admin depois da primeira entrada com passkey: aplicação (FQDN, servidor interno, porta, caminho), proteção na frente (Cloudflare com prova de origem, outros proxies) e desafio anti-robô (nativo, Turnstile ou reCAPTCHA v3). Entrega o `apps.env` e os comandos do servidor em ordem; a console não grava nada no servidor (BK-CO31).
- Desafio no `apps.env` (`POSSESSIO_CHALLENGE_*`), bloco `challenge` gerado pelo `apps.sh`; o segredo do provedor é gravado só no servidor, sem eco, por `apps.sh challenge-secret`, e o gate lê de `POSSESSIO_CHALLENGE_SECRET_FILE` (BK-CO32, BK-CH41, ST-428..429).

### Alterado (CI, branch `chore/acronym-check`)

- A lane policy roda `bun tools/brand/acronym.ts --check`: README ou rodapé da console fora da fonte `tools/brand/acronym.json` reprova, e o gerador ausente também.

### Documentação (branch `docs/sigla-recursiva`)

- O nome segue Possessio e passa a ter uma sigla recursiva: POSSESSIO = Possessio Obstructs Stolen Sessions, Enforcing Sender Signatures In Operation. A expansão, com tradução, entra nos READMEs (raiz, `docs/` e `docs/brand/`) em inglês, português, espanhol e chinês simplificado, e no rodapé da console (`about.acronym`, inglês e português)
- Fonte única da sigla: `tools/brand/acronym.json`. `bun tools/brand/acronym.ts` reescreve as linhas marcadas dos READMEs e a chave da console; `--check` falha se alguma divergir

### Adicionado (sinal de caminho, branch `feat/flow-transicoes`)

- `go/flow`: o modelo (versão 2; a 1 continua aceita) ganha o grafo de quem segue quem por classe, só de sessões, com contagem, intervalo mínimo plausível e repetição máxima por passo, aprendidos de forma determinística. Sinais novos, todos só em `monitor`: `flow.rare_transition` e `flow.too_fast` (baixos) e `flow.excessive_repeat` (médio); passo que segue um dos anteriores fica incerto em vez de raro (abas paralelas). Amostra pequena não gera sinal. Histórico dividido em 32 faixas com cadeado próprio: +0,4 µs por pedido num núcleo e menos custo sob concorrência (`flow/bench_test.go`).
- Aprovação assinada do modelo (`<modelo>.approval`, ES256 de pessoas, cadeia do modelo anterior para histórico e volta atrás) e `possessio-flow diff|approve|verify`. O gate com `flow.approvers` só sobe com o modelo aprovado (`flow.minApprovers`, 1 a 5); sem isso sobe como antes e registra o resumo do modelo. Requisitos BK-F43..F52, testes FT-27..FT-40, ameaças ST-700..ST-707 em `spec/suite/flow-path.md`.

### Adicionado (CSP adaptativa e integridade de script, S-0054, branch `feat/csp-adaptativa`)

- `go/csp` e `possessio-csp`: filtro `ext_proc` entre o WAF e o gate, falha fechada, que acrescenta `Content-Security-Policy` e `Content-Security-Policy-Report-Only` por rota à página do legado sem reescrever o HTML nem trocar a política da própria aplicação. Recebe os relatórios (`report-uri` e Reporting API) com teto de tamanho, de lote e de taxa, minimiza (sem query, amostra nem referrer) e agrega repetições.
- Aprendizado: inventário só de leitura das páginas das rotas em `learn` (hashes dos scripts e estilos inline e origens) e uma política candidata que nunca propõe `unsafe-*` nem curinga. Contra contaminação: limiar de clientes distintos, filtro de reflexo (o que aparece no alvo do pedido não é aprendido) e conflito de digest fora da proposta.
- Integridade de script: SHA-256 do corpo decodificado (identity, gzip, deflate) de cada script servido; `monitor` registra, `enforce` recusa com 403 o script alterado, fora da lista ou que não dá para verificar.
- Versões da política em cadeia SHA-256 com `approve`, `rollback`, `status` e `check` na CLI; a versão é conferida contra a história antes de valer e o serviço mantém a atual quando a nova não fecha.
- Envoy de referência com o filtro `possessio.csp`; `l7.CheckEnvoy` aceita o filtro só entre o WAF e o gate. Console: tela "Política do navegador (CSP)", só leitura. Laboratório `deploy/lab/csp` com Envoy e Chromium (9 de 9). Spec `spec/suite/csp.md` (BK-CP), ameaças ST-640 a ST-651, alvos de fuzzing do inventário e dos relatórios. `golang.org/x/net` passa a dependência direta (tokenizador HTML).
- Promoção automática (`possessio-csp auto`, processo à parte com escrita no repositório): sob ataque (postura `paranoia` da camada de runtime do possessio-l7) a rota em aprendizado vai para `enforce` na hora, só com o que foi visto antes do ataque; fora dele, depois de 14 dias aprendendo, 7 sem mudança na candidata e 50 clientes distintos, a menos que aplicar quebre algo; `promote: manual` deixa a rota com o operador. Toda versão automática fica no histórico e se desfaz com `rollback`.
- Assinatura: com token de licença, a borda classifica indicadores de comprometimento (script aprovado alterado, origem de fora recusada por política aplicada), envia à central dos assinantes em mTLS, sem aplicação, caminho, página nem cliente, e aplica a lista de scripts comprometidos da central (`deniedScripts`, recusados também em `monitor`). Sem token nada disso liga e a proteção não muda.
- Relatórios do navegador lidos só pelo `jsonstrict` (membro repetido ou desconhecido, tipo errado e dado sobrando recusados), com rota própria no Envoy de referência que limita o corpo a 16 KiB antes de chegar ao `possessio-csp`; log de eventos, estado e repositório de versões lidos do mesmo jeito.
- O filtro de reflexo passa a valer também para tratadores de evento, links `javascript:` e fontes de imagem, estilo e formulário: um link forjado não segura mais a promoção de uma rota. Laboratório com a fase de ataque: 12 de 12.

### Segurança (Go 1.27.5 e golang.org/x/net v0.64.0, branch `fix/go-1.27.5`)

- `go/go.mod` pede Go 1.27.5 e `golang.org/x/net` v0.64.0 (com `x/sync` v0.25.0, `x/sys` v0.50.0, `x/text` v0.44.0): corrige GO-2026-7037, GO-2026-7038, GO-2026-7039, GO-2026-7049, GO-2026-7051 e GO-2026-7052, altas e alcançáveis segundo o govulncheck (alocação excessiva ao ler tipos de mídia e `Content-Disposition` no `net/http` e no `mime/multipart`, memória no `encoding/json`, CPU no IDNA e no `ReverseProxy` com muitos trailers, conexão HTTP/2 por proxy HTTPS reaproveitada para outro destino).
- Imagens: `golang:1.27.5` fixado pelo digest do índice multiplataforma em `deploy/hardening/images.lock`, `deploy/container/images/go-service.Dockerfile` e `deploy/waf/Dockerfile`.
- CI e liberação: `GO_TOOLCHAIN=go1.27.5+auto` em `tools/ci/versions.env` (vale também para `go/sensor`, cujo `go.mod` pede 1.20), `go-version` 1.27.5 nos workflows e no `codeql.sh`.
- Sensor (`go/sensor/build.sh`, alvo `modern`) e laboratórios (`deploy/lab/l7`, `deploy/lab/legacy`) passam a Go 1.27.5.

### Bloqueio de atacantes na Cloudflare e IP real do cliente (S-0052, branch `feat/edge-ban`)

- `go/ban` e `possessio-cfban` (na imagem da console): ação do fail2ban que bloqueia e desbloqueia na Cloudflare por nota exata `possessio-ban:<jail>`, com novas tentativas, reconciliação a cada 15 minutos e faixas que nunca são bloqueadas (privadas, Cloudflare, proxies, ignorados); o token fica só num arquivo root 0600 e viaja só no cabeçalho Authorization (BK-BAN01..BAN12, ST-600..ST-612).
- `deploy/container/ban.sh` (`token`, `apply`, `sync`, `test`): instala filtros, ação e jails (`possessio-edge` para recusas do WAF, `possessio-modsecurity` para um nginx, e jails web que já existem), reinicia cada jail com `reload --restart`, confere as ações, guarda `.prev`, liga o timer e faz o teste 0, 1, 0 (BK-BAN15, BK-BAN16). Gera o `realip.conf` do nginx (BK-BAN13).
- Borda: endereço real do cliente por `POSSESSIO_EDGE_CLIENT_IP` (`direct`, `cloudflare`, `proxies`) no `apps.env`; só as faixas do proxy abrem conexão; log só-acréscimo das recusas do WAF em `/var/log/possessio/edge/refused.log` (BK-BAN12, BK-BAN14).
- Console: tela "Bloqueio de atacantes" que prepara `ban.env` e `apps.env` e nunca vê o token (BK-CO29). Plano de integração com a Cloudflare em seis etapas (`spec/suite/cloudflare.md`).
- Prova de origem da Cloudflare (etapa 3, todos os planos): `cloudflare.sh origin-proof` gera um certificado de cliente por nome com uma CA de uso único (nenhuma chave fica no servidor), envia à Cloudflare, ensina a CA à borda antes de ligar os nomes, renova todo dia perto do vencimento e limpa o antigo; a borda confere em `POSSESSIO_EDGE_ORIGIN_PROOF=log` e depois `require`, e atrás da Cloudflare o certificado da conexão não vai ao gate (BK-BAN17..BAN22, ST-613..ST-617).
- Proteção na frente (CDN, DDoS e primeiro WAF), opcional e genérica por fornecedor, com a Cloudflare primeiro: tela "Proteção na frente (CDN)" na console prepara as linhas da borda no apps.env, o cloudflare.env e o realip do nginx, e mostra a situação da lista do fornecedor; `provider.sh` busca a lista oficial da Cloudflare todo dia por HTTPS, confere, retém encolhimento grande e, quando muda, gera de novo a borda (com volta atrás), o fail2ban e o nginx; `possessio-cfban ranges update|show` e `-ranges` (BK-BAN23..BAN27, BK-CO30, ST-618, ST-619). A tela de bloqueio de atacantes mostra a borda só para leitura. Códigos internos tirados dos textos da console.

### Corrigido (sessão do navegador presa ao aparelho no Chrome real, branch `fix/dbsc-nomes-w3c`)

- DBSC: os cabeçalhos usavam os nomes de um rascunho antigo do WICG (`Sec-Session-*`), que nenhum navegador envia; a rota que exige DBSC recusaria o Chrome 146, que liga o DBSC com os nomes do First Public Working Draft da W3C (21/08/2025). Os nomes passam a ser `Secure-Session-Registration`, `Secure-Session-Response`, `Secure-Session-Challenge` e `Sec-Secure-Session-Id`, com `WireVerified` verdadeiro e `WireSpecVersion` dizendo contra qual rascunho os nomes foram conferidos. O endpoint de refresh do `gatehost` pede a prova com 403, como manda a seção 8.5 (era 401).
- Cofre da história do aparelho: `Secure-Session-Response` e `Sec-Secure-Session-Id` entram na lista de cabeçalhos de credencial (os nomes antigos continuam), para o id da sessão DBSC nunca ser gravado.
- Teste: a raiz EC P-384 do Google, a única dos aparelhos com provisionamento remoto desde 10/04/2026, segue fixada ao lado da RSA.

### Adicionado (criptografia híbrida pós-quântica, S-0057, branch `feat/pq-hibrido`)

- `go/internal/pqc`: assinatura composta ML-DSA-65 + Ed25519 da RFC 10073 (`id-MLDSA65-Ed25519-SHA512`, as duas metades obrigatórias, contexto por tipo de artefato), chave presa ao algoritmo (`pqc.Key`), catraca anti-rebaixamento (`pqc.Ratchet`) e políticas de TLS: `Strict` (TLS 1.3, só `X25519MLKEM768`, `SecP384r1MLKEM1024`, `SecP256r1MLKEM768`, grupo conferido depois do handshake, falha fechada) e `Prefer` (híbrido primeiro, clássico aceito para terceiros). Só biblioteca padrão.
- TLS estrito entre componentes: telemetria, história, console → telemetria, sync do plano de controle, `ext_authz` do gate, egress e WAF. Preferencial com Redis, SIEM, Vault e relay SMTP.
- Assinatura composta nos checkpoints da trilha de auditoria (telemetria), na trilha, nos pacotes de evidência e na trilha de acesso do cofre da história, e na trilha própria da console (migração automática da chave). `verify-audit -require-hybrid`.
- Especificação `spec/suite/post-quantum.md` (inventário, regras BK-PQ01..PQ08, limites dos padrões externos), ADR S-0057, ameaças ST-730 a ST-739, modelo Lean `PqHybrid`.

### Alterado (atualização, S-0057)

- O gate passa a exigir TLS 1.3 com grupo híbrido no `ext_authz` e no listener de decisão. Gateway de terceiro sem TLS híbrido: `POSSESSIO_GATE_TLS_PQ=prefer` (registrado na partida). Valor desconhecido recusa a partida.
- Envoy → gate e Envoy → WAF em TLS 1.3 com `X25519MLKEM768` (`tls_params` com mínimo e máximo TLS 1.3 e `ecdh_curves`) em `deploy/envoy`, `deploy/hardening/mtls`, no SDS do SPIRE e nas bordas geradas pela CLI (Envoy; nginx com `proxy_ssl_protocols TLSv1.3` e o grupo híbrido; Kong com o grupo híbrido primeiro). Sem isso o Envoy fica em TLS 1.2 no upstream e o gate estrito recusa o `ext_authz`. Compose e Kubernetes declaram `POSSESSIO_GATE_TLS_PQ: strict`.
- `POSSESSIO_GATE_INTERNAL_TLS_PQ` (padrão: o valor de `POSSESSIO_GATE_TLS_PQ`) afrouxa só o listener interno para um IdP sem TLS híbrido; o componente opcional do Keycloak no Kubernetes usa `prefer`.
- `possessio-telemetry gen-audit-key` e `possessio-history signkey` passam a gerar só chave composta (`MLDSA65-ED25519 PRIVATE KEY`). Chaves Ed25519 já configuradas continuam funcionando até a troca; depois da troca, checkpoint Ed25519 depois de um composto quebra a trilha.

### Adicionado (o modelo formal ligado ao código em nove módulos, branch `feat/formal-modulos`)

- `formal/OracleBind/`: a ligação da decisão do gate estendida a sincronização do painel (`go/cpsync`, 4.098 bundles), fence do sensor (800 sequências), certificado do cliente no servidor (1.500 cadeias), patch virtual do WAF (1.500 pacotes), guard (1.500 pedidos), desvio do deceive (1.200 sequências), contador de `cRLNumber` (400 sequências), adaptador de gateway (1.500 pedidos) e cadeia da trilha de auditoria (1.200 trilhas adulteradas). Cada módulo tem um teste Go que grava `spec/contract/<módulo>-observations.json` e falha se o arquivo não for o que o código produz; `check.ts` confere o modelo em cada entrada. Todas as entradas conferem.
- `go/internal/formalobs`: o gravador comum das observações. `go/cpsync/verify.go` separado em envelope e decisão, sem mudar ordem nem motivos.
- `formal/module-mutants.ts`: erros plantados no código Go de cada módulo; 58 de 58 trocas pegas pela ligação (SHA-1 e extensão crítica desconhecida no certificado do cliente, que o verificador x509 do Go recusa logo depois, pelo motivo da recusa, que o modelo também dá) e 30 de 30 trocas nos modelos pegas por teorema ou entrada gravada.
- Modelos corrigidos para seguir o código, com teoremas refeitos e novos (340 no total): reinício do fence (`reboot_keeps_replay_state`, `reboot_forgets_simulations`); RSA acima de 4096 bits e profundidade da cadeia verificada no certificado do cliente (`huge_rsa_rejected`, `verified_too_deep_rejected`); prazo nulo, emissão no futuro e releitura no patch virtual (`issued_in_future_refused`, `loadable_never_lower`, `loadable_valid`); sem mudar o modelo de referência do adaptador nem os seus teoremas, `Suite/AdapterCode.lean` traz, ao lado dele, o adaptador como o código está (cabeçalhos do desafio e de sinal de risco passam ao gate, XFCC montado do certificado declarado, XFCC sempre removido sem borda), com `translateCode_nil` ligando os dois e `identity_reaches_gate_only_if_pass`, `cert_to_gate_only_from_edge`, `fingerprint_only_from_edge`, `xfcc_stripped_unless_kept` novos.
- Patch virtual: pacote com o serial do último aceito e outro conteúdo é recusado com `vpatch.SERIAL_CONFLICT` no gate e no updater (antes passava como releitura); o gate registra um alarme e mantém o pacote aceito. Spec §6 linha 13a e BK-EX58; no modelo, `same_serial_other_content_refused`.
- Checagem formal: `check.ts`, `model-mutants.ts` e `module-mutants.ts` pegam a mesma trava (`formal/lock.ts`); a comparação do `check.ts` é a nativa e uma divergência é conferida por um segundo caminho antes de acusar o modelo. Os testes que gravam observações usam o gerador com semente do projeto.

### Corrigido (falhas críticas de 2026: forma do corpo no WAF, branch `fix/falhas-multipart`)

- WAF: um payload depois do milésimo argumento passava sem inspeção. O Coraza guarda 1000 argumentos e descarta o resto em silêncio; o mesmo `<?php` como primeiro argumento era recusado e como argumento 1001 chegava ao backend em `enforce` (medido no laboratório das falhas de 2026). Agora o pedido que chega ao limite é recusado (regra local 18030, 413) e `tx.max_num_args` é 255, o valor recomendado pelo CRS (BK-WAF43, ST-740).
- WAF: recusa multipart sem `Content-Length` (18032, 411), mais de 600 cabeçalhos de parte (18033, 413) e nome de campo com mais de 32 níveis (18031, 403), as formas do PHP2Shell (CVE-2026-109618/109619) que quebram o parser antes da aplicação (BK-WAF44..46, ST-741). As regras locais aparecem com `disruptive=true` em `monitor`, para a prontidão contar o que o `enforce` recusaria. Conjunto de regras `possessio-4`.

### Corrigido (falhas críticas de 2026: SCTP e AF_ALG fora do sandbox, branch `fix/falhas-seccomp-sctp`)

- seccomp: os perfis do Envoy e do `possessio-waf` filtravam `socket` só pela família, e AF_INET com `SOCK_SEQPACKET` e protocolo 0 abre SCTP, o passo de root do nginx2root. No laboratório das falhas de 2026 o SCTP abriu com os dois perfis e com o padrão do runtime. Agora `socket` exige família, tipo (stream ou datagrama, `MASKED_EQ` 15) e protocolo (0, TCP ou UDP), e o `check-edge-sandbox.sh` recusa perfil que filtra só a família, libera o protocolo 132 ou AF_ALG (BK-EX38, ST-742).
- `deploy/hardening/seccomp/possessio-gate.json`: perfil do gate (o do WAF mais AF_UNIX e as chamadas do log de decisões), conferido pelo checador; ainda não ligado no Compose nem no Kubernetes, que usam o padrão do runtime.
- Hosts: `host-prepare.sh` e Flatcar bloqueiam também `algif_aead` (e o Flatcar `rds` e `tipc`); o Bottlerocket bloqueia `sctp`, `dccp`, `rds`, `tipc` e `algif_aead` por `settings.kernel.modules`.

### Corrigido (falhas críticas de 2026: Envoy 1.36.13, branch `fix/falhas-envoy-pin`)

- Envoy 1.36.2 → 1.36.13 (`distroless-v1.36.13` em produção e no Kubernetes, `v1.36.13` nos laboratórios), por digest, nas duas arquiteturas. A 1.36.12 corrige o libbrotlidec (Brotli2Shell, CVE-2026-111497). `tools/edge/validate.sh` usava `v1.34-latest` e agora usa a mesma imagem fixada.
- `deploy/hardening/test/envoy-pin.test.sh`: recusa Envoy abaixo do piso ou em `-latest` em qualquer arquivo que fixa a imagem, e qualquer filtro decompressor na configuração (BK-H24, ST-743).

### Corrigido (token de outro usuário junto de um DPoP válido, branch `fix/token-alheio`)

- Gate: numa rota só de DPoP, o pedido que já cumpria a rota não consultava o cadastro pelos tokens achados fora do `Authorization` (cookie, outro cabeçalho, corpo). O atacante mandava a própria credencial DPoP válida e, num cookie, o token simples de um usuário com aparelho, e o pedido passava em todo modo. Agora o pedido que leva, fora do `Authorization`, o token de um usuário diferente do dono do token do `Authorization` é recusado com `token.FOREIGN_SUBJECT` em todo modo, tenha esse usuário aparelho ou não (cliente legítimo não manda o token de outra pessoa). O token do próprio usuário num cookie continua passando. A recusa indevida em aplicações legadas é medida na bateria de compatibilidade do protocolo. Suspeita levantada pela revisão de outro fornecedor e confirmada no cenário T15 (`TestStraySubjectOnSettledDpopRoute`). O modelo formal ainda não tem tokens fora do `Authorization`.
- Teste novo `TestRouteChoiceIgnoresFileOrder`: a escolha da rota não depende da ordem no arquivo (o gate ordena por especificidade e recusa rotas ambíguas), então reordenar rotas não escapa da segunda assinatura do sincronizador. A suspeita da mesma revisão não se confirmou.

### Corrigido (modo `off` falha fechado com dependência fora do ar, branch `fix/off-falha-fechada`)

- Gate: em `off`, pedido vinculado com o cadastro, o JWKS ou o cache de replay fora do ar fica indisponível (503), também o token com `cnf` e a própria prova. Antes a exceção do `cnf` deixava passar, durante a queda, o aparelho revogado (cadastro fora) e a mesma prova repetida (cache fora). Achado por uma bateria de transição e, de forma independente, pela revisão de outro fornecedor: nenhum modo deixa passar um pedido cujo vínculo não pôde ser estabelecido.
- `formal/`: `verdict` sem a exceção; `off_deps_down_bound_unavailable` vale para qualquer token; o antigo limite declarado vira o contraexemplo `old_off_rule_let_cnf_token_through` (com `oldVerdict`). A matriz de aparelho muda 10 casos de `allow` para `unavailable`. Contagem de teoremas igual.

### Adicionado (NemesIIS recusada nas aplicações IIS/ASP.NET mesmo em monitor, BK-WAF47..49, ST-723, branch `feat/nemesiis-enforce`)

- `apps.env`: campo opcional `POSSESSIO_APP_<n>_PLATFORM` (só `iis-aspnet`), validado por `apps.sh` e pelo console; a borda envia a marca como metadado gRPC (`x-possessio-platform`) do stream de `ext_proc` daquele host virtual, por `ExtProcPerRoute`. Aplicações sem a marca não mudam.
- `go/waf`: motor Coraza de plataforma, sempre em `enforce`, com as regras locais 18040 (separadores de linha, aspas curvas, CR/LF no caminho), 18041 (segmento `...`) e 18042 (as mesmas formas em `%uXXXX`). Só recusam; o ASP.NET comum, com sessões sem cookie, passa. A marca vem só do stream, nunca de um header do cliente.
- Console: coluna e seleção de plataforma na tela de aplicações.

### Adicionado (falhas críticas de 2026: catálogo de patches virtuais, branch `fix/falhas-vpatch-2026`)

- `deploy/waf/vpatch/catalog-2026.json`: regras prontas no formato `possessio-vpatch/1` (ids 9502601 a 9502699) para NemesIIS, vBulletin2Shell, ToolShell, ProxyShell, React2Shell, Plex2Shell, Ruby2Shell e WP2Shell, as falhas que chegaram ao backend no laboratório das falhas de 2026 com o CRS em enforce. Cada entrada traz vetores e controles, conferidos com o Coraza real por `go/waf/catalog_test.go`; o operador escolhe, preenche as datas e assina (BK-EX60, ST-744). A entrada da NemesIIS só recusa a sessão sem cookie do ASP.NET quando ela vem junto de separador de linha ou aspas curvas codificados, ou de segmento de três ou mais pontos; a sessão sem cookie sozinha passa.
- Motor de patch: regra local 18012 preenche `REQUEST_BODY` com qualquer processador de corpo, para o patch olhar o corpo `text/plain` das Server Actions.

### Corrigido (falhas críticas de 2026: borda de produção igual à referência, branch `fix/falhas-borda-producao`)

- `deploy/hardening/mtls/envoy-production.yaml` (o modelo do `apps.sh`) não tinha `normalize_path`, prazos de pedido, `DROP_HEADER` de sublinhado, o 413 cedo de corpo acima de 64 KiB nem o 405 de método, aceitava qualquer `Host` e não mandava o corpo ao gate. Agora carrega os blocos `possessio-l7` `hcm` e `early-routes` da referência, as opções de caminho e `with_request_body`; o `apps.sh` põe as recusas cedo na frente das rotas de cada aplicação. Teste de deriva em `go/l7` e no `installer.test.sh` (BK-L7-64, ST-745).

### Adicionado (assinatura transparente do navegador, S-0046, branch `feat/browser-sign`)

- `go/bsig`: o gate serve uma página de partida que registra um Service Worker; o SW cria uma chave ECDSA P-256 não exportável no WebCrypto (IndexedDB) e assina cada pedido com RFC 9421, com `Content-Digest` da RFC 9530, `created`, `nonce` e `keyid`; o gate confere antes de encaminhar, gasta o nonce no cache de replay, vincula o hash do cookie de sessão da aplicação à chave e recusa o cookie sem assinatura ou de outra chave em qualquer modo. Bilhete curto para o upgrade do WebSocket, invólucro para o Service Worker próprio da aplicação, desafio anti-robô resolvido pelo SW (BK-BS01..BS52, ST-490..ST-509). Sem dependência nova.
- Gate: rota `require: "browser-sig"`, `browserSig: true` na rota de re-onboarding, caminhos próprios `/.possessio/bs/`; `possessio-gate` liga com `POSSESSIO_BSIG_CONFIG` e `POSSESSIO_BSIG_TICKET_KEY`.
- Laboratório `go/cmd/possessio-bslab` (proxy com o gate em processo e aplicação legada mínima) e bateria de navegador `tools/bsig-lab/browsers.ts` (Chromium, Chrome, Firefox, WebKit, Safari do iPhone no simulador, DVWA).
- Dependência direta nova `golang.org/x/net` (já vinha indireta pelo grpc), só no laboratório: o `/ws` da aplicação legada usa `golang.org/x/net/websocket` em vez do handshake à mão com SHA-1, sem `#nosec`. Entrou em `tools/ci/go-deps-allow.txt`.

### Corrigido (revisão simulada, rodada S4: corpo cortado no limite de inspeção)

### Adicionado (laboratório de atestação, 2026-12-09)

- `deploy/lab/attest`: App Attest pedido a um iPhone físico pelo `AppAttestAttestor` do SDK e conferido pelo verificador de produção (`go/attest`) com a raiz fixada da Apple. Duas atestações conferidas (ambiente `production`, aceita pelo verificador estrito; ambiente `development`, recusada por ele e aceita só com a permissão explícita), com quatro contraprovas cada (outro desafio, outra chave, outro app, seis meses depois). Só os resumos da verificação ficam no repositório: o objeto de atestação traz o Team ID da Apple e fica na máquina de quem roda o lab. Novo comando `possessio-attestlab` (`challenge`, `verify`).

### Alterado (o modelo completo acompanha as regras de 2026-12-09)

- `Suite/GateFull.lean`: a recusa do token de outro usuário fora do `Authorization` (`token.FOREIGN_SUBJECT`) entrou no modelo completo, com dois teoremas novos (319 no total; nenhum anterior mudou): não repassa em modo nenhum, e o pedido com token que repassa só traz tokens do próprio usuário fora do `Authorization`. O modo `off` que falha fechado já vinha de `Suite.verdict`.
- `spec/contract/gate-full-observations.json` regravado: os mesmos 6.367 pedidos, 341 deles agora recusados por `token.FOREIGN_SUBJECT`; modelo e gate decidem igual em todos.
- `formal/model-mutants.ts`: 91 trocas, 85 detectadas (78 por pedido gravado, 7 por teorema). Das seis restantes, quatro são regras redundantes e duas não são alcançadas por pedido nenhum; uma dessas deixou de ser alcançada com a regra nova e está anotada no script.

### Adicionado (revisão simulada, rodada S5: o modelo formal cobre o gate inteiro)

- `formal/PossessioFormal/Suite/GateFull.lean`: uma função só (`Suite.Full.decide`) para a decisão inteira do gate, das recusas de forma à gravação do `jti` e à regra do corpo, usando a regra do modo que já existia sem alterá-la. `Suite/GateFullTheorems.lean` traz 13 teoremas sobre ela (317 no total); nenhum teorema anterior mudou.
- `go/gate/full_model_test.go`: para 6.367 pedidos (os casos de contrato e as matrizes do gate, mais oito variações com semente de cada um), grava o que cada peça do gate responde e o que o gate decide em `spec/contract/gate-full-observations.json`. O `formal/check.ts` roda o modelo em todos e falha com qualquer diferença de tipo, motivo ou gravação do `jti`.
- `formal/model-mutants.ts`: troca uma regra do modelo por vez e confere que os pedidos gravados percebem. 85 de 89 trocas detectadas (79 por pedido gravado, 6 por teorema); das quatro restantes, três são regras redundantes e uma não é alcançada por pedido nenhum, todas explicadas no script.
- README do estudo de latência: a execução 3 tem duas respostas erradas no braço `envoy-jwt`, agora mencionadas.
- `formal/README`: seção nova com o que o modelo completo cobre, como se liga ao código e o que fica de fora; corrigida a frase que dizia que a rota mista não tinha matriz gerada.

### Decidido pelo mantenedor (depois da revisão simulada, rodada S4)

- A regra do corpo do pedido vale igual em todo modo e está escrita em `spec/suite/adapters.md` ("O corpo do pedido"): o pedido que cumpriu a exigência da rota passa com corpo não inspecionado; o que só passa pelo modo relaxado é recusado. A mudança da rodada S3 no gate fica aceita.
- Rota de sessão em `monitor` e `off` com o cadastro fora do ar: o pedido com sessão aceita e token com `sub` continua recebendo 503, embora passe em `enforce`. O comentário do gate passou a dizer isso.
- READMEs dos laboratórios: as seis execuções do laboratório de legados descritas (uma delas é a única evidência guardada do corpo cortado antes da correção), a janela da matrícula deixou de ser chamada de pior caso, a divisão entre salto e trabalho do gate foi retirada, as paradas das execuções 5 e 6 descritas.

### Adicionado e corrigido (revisão simulada, rodada S4)

- Adaptador: o corpo que chega com 64 KiB ou mais, ou com tamanho diferente do `content-length`, não conta mais como visto inteiro. O Envoy às vezes entrega o corpo cortado sem o aviso de corpo parcial, e o pedido passava em `monitor` e `off` como inspecionado (laboratório de legados, K4: 9 de 40 e 4 de 40 antes, 0 de 40 depois).
- Laboratório de legados: a borda tem o teto de corpo do modelo de produção; a matriz tem 270 células, separa corpo grande com e sem `content-length`, grava quem respondeu cada célula (borda, gate ou aplicação) e a decisão do gate, e ganhou dois clientes atacantes e os pedidos K1 a K4. A janela do token ao portador depois da matrícula passou a ser medida no pior caso (27,66 s e 28,36 s).

- Laboratório de legados: a borda tem o teto de corpo do modelo de produção; a matriz tem 270 células, separa corpo grande com e sem `content-length`, grava quem respondeu cada célula (borda, gate ou aplicação) e a decisão do gate, e ganhou dois clientes atacantes e os pedidos K1 a K4. A janela do token ao portador depois da matrícula foi medida com o cache do cadastro já aquecido (27,66 s e 28,36 s); o README deixou de chamar isso de pior caso.
- Estudo de latência: braço `null-authz` (só o salto gRPC do `ext_authz`), origem de cada resposta errada gravada, decisões 503 do gate e contadores do Envoy ao lado do resultado. O 503 medido veio do próprio gate (`unavailable.REPLAY_CACHE`), não do Envoy; o README dizia o contrário sem evidência.
- READMEs dos dois laboratórios corrigidos: a observação de vínculo não é um INSERT síncrono; a borda não é o único caminho até as aplicações no laboratório.

### Corrigido (revisão simulada, rodada S3)

- Adaptador: o corpo que chega com 64 KiB ou mais, ou com tamanho diferente do `content-length` do pedido, não conta mais como visto inteiro. O Envoy às vezes entrega o corpo cortado em `max_request_bytes` sem o cabeçalho `x-envoy-auth-partial-body`; o adaptador confiava só nele, e um corpo grande sem `content-length` passava em `monitor` e `off` como se tivesse sido inspecionado. Medido no laboratório de legados: 9 de 40 e 4 de 40 pedidos em duas execuções antes da correção, 0 de 40 depois.

### Adicionado (revisão simulada, rodada S3: ligação do modelo às rotas sem aparelho)

- `spec/contract/gate-token-route-matrix-cases.json`: 240 casos gerados das rotas `dpop`, `dbsc` e `dbsc-or-dpop`, com o veredito esperado vindo do modelo (`lake exe oracle token-route`). `TestGateTokenRouteMatrix` roda todos contra o gate; `formal/check.ts` falha se os casos não forem o que o modelo decide. Com a regressão das rotas de sessão, 32 casos falham.
- `Gate.lean`: cinco teoremas novos, nenhum alterado. Rota de sessão com usuário cadastrado e sem sessão aceita é recusada em modo relaxado; com o cadastro fora do ar nunca passa; a prova que não cumpriu a exigência, com o cadastro fora, nunca passa (o gate consulta a chave da prova, e o modelo anterior não tinha esse fato).

### Corrigido (revisão simulada, rodada S3, revisor A)

- Gate: a regra do usuário cadastrado voltou a rodar nas rotas de sessão (`dbsc`, e `dbsc-or-dpop` sem DPoP) em `monitor` e `off`. A correção da rodada S2 pulava a consulta ao cadastro quando não havia falha registrada, e nessas rotas a exigência só é conferida depois: o token ao portador de quem tem aparelho passava sem sessão. A consulta agora só é pulada no caminho de token, onde a exigência já foi conferida (`TestRelaxedEnrolledUserBearerRefusedOnSessionRoutesInRelaxedModes`).

### Corrigido (revisão simulada, rodada S3)

- Gate: o pedido que cumpre a exigência da rota não é mais recusado com `request.BODY_NOT_INSPECTED` em `monitor` e `off` quando o corpo passa do que o gate inspeciona. A recusa continua para o pedido que só passaria por causa do modo relaxado. Achado pela matriz de migração do laboratório de legados. Estreita a regra de corpo não inspecionado.

### Adicionado (revisão simulada, rodada S3)

- `possessio-bench study`: latência em laço aberto, braços em ordem sorteada, 20 rodadas, intervalo de 95% por reamostragem, comparação com o Envoy sem autorização e com o `jwt_authn` do Envoy.
- Laboratório de legados: matriz de migração (13 funções × sem borda, off, monitor, enforce × três clientes), listener sem gate como linha de base, subcomando `table`.

### Alterado (pedido da fila de merge sobre o ramo do serviço de matrícula)

- Nenhuma supressão de analisador no código novo: `possessio-enroll` lê e grava arquivos pela raiz do diretório (`os.Root`) e responde JSON pelo codificador; o cliente do laboratório de legados fala só com endereços fixos, lê e grava pelo diretório de estado e não chama processo nenhum (o log de decisão do gate chega por arquivo, e o listener do operador por um sidecar no mesmo namespace de rede).
- O subcomando `possessio-enroll operator` saiu: o listener do operador é alcançado por túnel ou sidecar.
- `Gate.lean`: os enunciados da rodada S1 voltaram como eram; o caso do pedido conforme é um teorema a mais. O modelo já dizia que esse pedido não consulta o cadastro; quem divergia era o código.

### Corrigido (revisão simulada, rodada S2, achados dos revisores sobre o trabalho das rodadas 1 e 2)

- Gate: o pedido que cumpre a exigência de uma rota sem aparelho (token vinculado e a prova dele) não consulta mais o cadastro em modo relaxado. Com a regra da rodada S1, a queda do cadastro derrubava com 503 em `monitor` e `off` o mesmo pedido que passava em `enforce`. Teste `TestRelaxedConformingRequestOnDpopRouteDoesNotNeedRegistry` e teorema `conforming_request_ignores_registry_on_token_route`; o modelo em Lean já dizia isso, e os enunciados dele não mudaram.
- `possessio-enroll`: o passo a mais tem idade (`POSSESSIO_ENROLL_STEP_UP_MAX_AGE`, 5 minutos por padrão, conferida na claim `auth_time`); o token vinculado a um certificado (`cnf` com `x5t#S256`) só vale na conexão que apresenta esse certificado (antes o `x5t#S256` era descartado); os desafios vencidos são removidos a cada minuto; a atestação posterior só é aceita em formato com verificador configurado.
- Laboratório de aplicações legadas: cada ataque passou a tirar um fator só e a exigir o motivo que o próprio gate gravou no log de decisão (antes bastava 401 ou 403, e o caso da chave errada era recusado pela falta do certificado, não pelo vínculo); as duas janelas medidas têm limite (validade do cache do cadastro mais 5 s) e falham acima dele; o resultado grava o commit, as versões e as imagens, e o log de decisão do gate fica ao lado; o caso "usuário conforme com o cookie de sessão de outro" entra como limite conhecido (a borda não enxerga a sessão da aplicação); o script confere as ferramentas, não depende do caminho da pasta e apaga as chaves descartáveis ao sair.

### Adicionado (serviço de matrícula, revisão simulada rodada S2, branch `feat/enroll-servico`)

- `possessio-enroll` (`go/cmd/possessio-enroll`, `go/enroll/httpapi`): a matrícula como serviço HTTP. Listener público em TLS com desafio, matrícula, atestação da chave instalada, renovação, rebind e revogação pelo usuário; listener do operador em loopback com suspensão, retomada e revogação. Cada chamada pública passa pelo verificador de access token e pelo validador de prova DPoP de `go/server`; falha de dependência responde 503.
- `go/pki/labca`: CA de aparelhos local, só para laboratório, atrás do mesmo `pki.CheckedIssuer` da produção.
- Laboratório de aplicações legadas (`deploy/lab/legacy`, `go/cmd/possessio-legacylab`): Keycloak, `possessio-enroll`, Envoy e `possessio-gate` na frente do DVWA e do Gitea sem alteração de código. O cliente faz o aplicativo legítimo e o atacante com token e cookie roubados, e mede a janela da revogação. Duas execuções gravadas, 25 verificações cada.
- `enroll.NoEnrollmentTimeAttestation`: recusa evidência enviada junto com a matrícula quando só a atestação da chave instalada é aceita.

### Corrigido (revisão simulada, rodada S1, pergunta do revisor A sobre token roubado na matrícula)

- Matrícula: o passo a mais passa a ser exigido de quem já teve aparelho, inclusive revogado. Antes, revogar o único aparelho do usuário devolvia a conta ao ponto em que um token sozinho cadastrava outro aparelho.
- Matrícula: `WithFirstDeviceStepUp` exige o passo a mais também na primeira matrícula; o binário liga por padrão (`POSSESSIO_ENROLL_FIRST_DEVICE_STEP_UP`). Desligado, a primeira matrícula é confiança no primeiro uso, e a especificação passa a dizer isso.

### Console: aplicações protegidas (branch `feat/console`, S-0041 e S-0040)

- Tela Aplicações protegidas: nome, endereço público, servidor interno, porta, caminho e modo em vigor de cada aplicação; incluir, editar e remover, conferido com as mesmas regras do instalador; a console entrega o novo `apps.env` e o comando, e um admin aplica no servidor (BK-CO28, ST-427).
- `deploy/container/apps.sh` (`check`, `render`, `apply`): o `apps.env` vira a fonte das aplicações; o assistente gera gate e borda por ele, e o `apply` mostra a diferença, guarda a anterior e recria envoy, gate e console (BK-CD69). A console lê `-apps-file`.

### Corrigido (revisão simulada, rodada S1, branch `fix/revisao-s1-vinculo-toda-rota`)

- Gate: a regra do usuário cadastrado (BK-X3) valia só nas rotas que exigem aparelho. Numa rota `dpop` em `monitor` ou `off`, o token ao portador de quem já cadastrou aparelho passava. Agora toda rota em modo relaxado consulta o cadastro pelo usuário do pedido; com aparelho cadastrado (revogado ou não) o pedido que não cumpre a exigência da rota é recusado, e sem resposta do cadastro ele não passa. Em `enforce` a rota que não exige aparelho continua sem consultar o cadastro. Modelo em `Gate.lean` (`enrolled_subject_not_relaxed_on_token_route` e mais quatro teoremas, com o furo guardado em `old_token_route_let_enrolled_bearer_through`).
- `go/pcontext`: `Verify` recusa com `CHECKS` a asserção que não traz `checks: passed` (pedido repassado em `monitor` ou `off` com checagem recusada, em que `sub` e `device_id` são o que o cliente apresentou). Quem mede o monitor liga `AcceptFailedChecks`. O `possessio-egress` tirava identidade dessa asserção.
- Plugin do Kong: com mais cabeçalhos do que o plugin lê, o PDK devolve só os primeiros; o pedido agora é recusado com 431 sem consulta ao gate, em vez de ser decidido pela metade.
- `possessio edge render`: `x-possessio-checks` entra na lista de cabeçalhos de identidade limpos na borda (nginx e Envoy). Um teste do gate falha se um nome de `IdentityHeaders` não for limpo em alguma borda de referência.

### Alterado (CI pública, branch `ci/actions-sem-cancelar-main`)

- `.github/workflows/ci.yml`: o run em andamento só é cancelado por commit novo em pull request (grupo por ref); push na main e o agendado ficam num grupo por SHA, e cada merge publicado tem o próprio run completo.

### Adicionado (listener interno, recarga e atestação no gate, S-0050, branch `feat/gate-go-paridade`)

- Gate: listener interno (`go/adapter/internalapi`, `POSSESSIO_GATE_INTERNAL_PORT`, padrão 9002) com `GET /v1/jwks` (só a chave pública da asserção, BK-X12) e `POST /v1/device-binding` para o `possessio-keycloak` (BK-I24): chamador por mTLS com SAN mapeado ou corpo assinado (BK-I43, `t` em até 60 s, chaves em `deviceBindingKeys`), só leitura, observação de vínculo enfileirada.
- Gate: recarga do `possessio-gate.json` em execução a cada `POSSESSIO_GATE_RELOAD_SECONDS` (até 60 s) e no `SIGHUP`, com troca atômica junto com os parâmetros de DPoP, token e asserção; arquivo inválido mantém o último válido (`config-alarm`); trocas de modo auditadas no log de decisão (`config-mode`) e alarmes de prazo a 7 dias e 1 dia (`mode-alarm`). Desligada com o sync do plano de controle.
- `go/attest`: verificação de App Attest e Key Attestation no servidor (BK-B14..B19), CBOR e DER estritos, cadeia só até as raízes configuradas e na ordem enviada, raízes da Apple e do Google fixadas pelo SHA-256 (o pin da Apple conferido em 2026-12-02 contra a cópia da Apple e duas bibliotecas independentes), testada contra `spec/vectors/attestation.json`. `enroll.PlatformAttestation` a liga à atestação da chave mTLS instalada.
- Ameaças ST-570 a ST-574.

### Alterado (testes, branch `test/siem-isolado`)

- `go/telemetry/source`: o TT-06 (5000 decisões com o SIEM travado em até 3 s) é teste de tempo de parede e passa ao passo isolated da lane go, sozinho, com o mesmo teto.

### Alterado (CI, branch `chore/identidade-unica`)

- `tools/ci/policy.ts`: autor e todo Signed-off-by têm de ser a identidade do projeto, que fica fora do repositório (`.git/info/possessio-identity`, ou a variável `POSSESSIO_IDENTITY`, que no Actions vem de uma variável do repositório); sem identidade configurada, o commit reprova. Sai a regra por domínio de e-mail. Teste `tools/ci/test/identidade.test.sh`.

### Corrigido (CI pública, branch `fix/actions-verde`)

- Primeiro run do Actions sobre a main pública: os achados do CodeQL corrigidos no código, sem aceite. `htu` (web) e o base64 da ponte React Native em varredura linear; faixa de commits do `policy.ts` trocada por inteiro ou recusada; `generate.ts` sem checar existência antes de ler; comprimento DER do `ClientCertificatePolicy` em `long`; `docker` e `bash` chamados por caminho resolvido (`Executables`, lista fixa e só entradas absolutas do PATH).
- `.github/workflows/ci.yml`: a lane policy recebe as ferramentas fixadas (o teste de ausências usa o gosec) e todas as Actions ficam fixadas por SHA.
- `go/sensor`: o teste NT-21 não lê mais as conexões reais do runner Linux.

### Corrigido (CI, branch `chore/ci-lane-ausente-falha`)

- `tools/ci/report.ts`: lane que a rodada devia executar e não aparece no summary (rodada morta no meio) entra no relatório como falha "não executada", e status vazio ou desconhecido reprova; antes, uma rodada da main interrompida na lane fuzz gerou relatório "pass" (o merge foi recusado pelo código de saída, não pelo relatório). Teste em `tools/ci/test/report.test.sh`, rodado na lane policy.
- `tools/ci/ci.sh`: o merge-check não roda mais `git worktree prune` ao sair; remove só o próprio worktree da fila (`possessio-ci/wt-*`), sem apagar o registro de worktrees de outras máquinas.
- `tools/ci/report.ts` não grava mais o host da máquina no relatório (nem nas notas `refs/notes/ci`), e o merge da fila sai assinado quando `commit.gpgsign` está ligado no repositório.

### Adicionado (release, branch `ci/release-artefatos`)

- `.github/workflows/release.yml`: job `stack` na tag `v*`, depois da CI completa do job `build`. Ele monta as imagens por digest no ghcr.io e as assina (`deploy/hardening/sign.sh`), gera o pacote do operador (`bundle.sh`) e o comando de entrada (`possessio-install.sh`, cópia de `deploy/container/bootstrap.sh`) e assina os dois com cosign keyless. Antes de publicar, confere cada assinatura com a mesma identidade do README e cria a Release com `possessio-install.sh`, `.sha256`, `.sigstore.json`, `possessio-stack-<versão>.tar.gz` e `.sigstore.json`. `contents: write`, `id-token: write` e `packages: write` só nesse job; todas as actions do workflow fixadas por SHA.

### Alterado (testes do gate, branch `refactor/gate-contract-harness`)

- O BK-X30 (contrato do gate pelos adaptadores) sai do pacote `gate` para `go/gate/gatetest`, um pacote de apoio exportado que só arquivos `_test.go` importam (`go list -deps ./go/cmd/...` não o lista). Some o `export_test.go` e, com ele, o pacote externo `gate_test`, que o carregador do gosec compilava sem os ganchos e deixava sem análise. Os 306 subtestes do `TestGateContractThroughAdapters` continuam os mesmos.

### Corrigido (história do aparelho, branch `fix/historico-leitura-estrita`)

- `go/history`: leitura estrita das fontes. Valor com tipo errado ou fora da gramática recusa a linha em vez de virar zero ou texto vazio; a recusa não esconde quebra de cadeia nem o aviso de linhas perdidas do gate. Método ou rota do gate fora da forma curta fica vazio e é contado, sem perder a decisão. Decisão e motivos fora da gramática (das extensões) ficam vazios e contados; aviso de perda ilegível conta como perda desconhecida. O gatilho de saída bloqueada usa a hora real do bloqueio, dispara com sensor ou hora ilegíveis e congela também decisão desconhecida, pedido ainda em andamento e pedido cujas linhas chegam atrasadas; bloqueio do WAF ou desvio que chega depois da junção ainda congela, na sessão do pedido; hora de bloqueio ilegível alarga a janela; toda contagem (inclusive linhas recusadas por fonte) vai ao SIEM; memória dos bloqueios com teto; bloqueio do WAF com modo desconhecido congela; a linha de modo do WAF não conta como recusada.

### Corrigido (gate, branch `fix/gate-credencial-completa`)

- Gate: um token vinculado não se esconde mais fora do Authorization. O gate varre o pedido inteiro (caminho, query, cabeçalhos, cookies e o corpo visto), também depois das decodificações que os backends fazem (percent par a par, escapes JSON, base64). O sujeito de todo token achado vai ao cadastro. Um `cnf` ilegível conta como vinculado. Uma prova cuja chave é de aparelho cadastrado conta como vinculada. Com dependência fora do ar em off, só passa o token com `cnf` e a própria prova.
- Gate: formulário ou JSON que não chega inteiro ao gate não passa em monitor nem em off (`request.BODY_NOT_INSPECTED`). O Envoy de referência manda até 64 KiB do corpo.
- Gate: o Authorization do app legado na rota do navegador segue com a aplicação, desde que não possa esconder um token vinculado.
- Gate: a varredura acha o token mesmo com ponto antes dele, em corpo gzip/deflate ou UTF-16, em cookie partido em pedaços, em base64 com prefixo, e o campo `access_token` em formulário, JSON ou multipart. Corpo parcial também é varrido em enforce. `sub` numérico vai ao cadastro. Método trocado por cabeçalho ou `_method` para outra rota é recusado (`route.METHOD_OVERRIDE`). Mais de 8 sujeitos num pedido é recusado (`request.TOO_MANY_TOKENS`) e o cache do cadastro tem teto. Uploads e corpos JWS legítimos voltam a passar.
- Gate (quinta revisão): cookies em pedaços juntados pelo nome e índice, JSON em UTF-7, `deflate` zlib e cru, codificação que o gate não abre (o corpo cru é varrido do mesmo jeito e conta como não inspecionado), `_method` em multipart e JSON (ilegível é recusado), corpo parcial de tipo ausente, sem tipo de mídia ou desconhecido recusado em monitor e off (só tipos binários conhecidos passam), Basic com byte fora de UTF-8, cabeçalho JWT longo. Todo sujeito de token não verificado vai ao cadastro mesmo com a credencial vinculada de quem mandou; com aparelho e prova de outro aparelho, não passa. Descompressão e camadas de decodificação gastam de um orçamento de trabalho separado: gzip grande e JSON aninhado legítimos passam.
- Gate (sexta revisão): `_method` só conta como campo (formulário, multipart, chave JSON) com as grafias do PHP (`.method`, `[method`, `%2Emethod`); `payment_method` e afins voltam a passar. POST com corpo parcial ou que o gate não abre, num caminho em que outro método cai em outra rota, não passa em modo nenhum. Cookie em pedaços entre aspas é juntado sem as aspas. Corpo com charset que o gate não lê (EBCDIC) é recusado (`request.CHARSET_UNKNOWN`).
- Gate: a leitura tolerante que acha `cnf` ambíguo saiu do gate para `go/internal/lenientjson` (só Token/Delim, com teste e fuzz próprios); o gate não usa mais `encoding/json`. O cabeçalho da prova é lido pelo parser estrito; quando ele recusa um cabeçalho em que um backend tolerante acharia `jwk` (repetido, com escape, em outra caixa), o vínculo é desconhecido e o pedido não passa. `sub` objeto ou lista num token escondido conta como token vinculado.
- DBSC: o valor do cookie percent-decodificado e o nome com a troca que o PHP faz contam.
- `formal/`: `Gate.lean` segue o gate com o cadastro fora do ar: proof cuja chave não deu para consultar, com token sem `cnf`, é vínculo desconhecido e não passa em modo nenhum, com ou sem `sub` (`registry_down_proof_without_cnf_never_allows`); a matriz de aparelho muda 6 casos de `allow` para `unavailable`. Em `off` com dependência fora do ar (cadastro, JWKS ou cache de replay), pedido vinculado cujo token não tem `cnf` não passa e fica `unavailable` quando as checagens passaram; só o token com `cnf` e a própria prova segue (`off_deps_down_bound_without_cnf_unavailable`; a exceção continua em `off_allows_bound_token_with_proof_when_registry_down`); contrato e matriz não mudam. 294 teoremas.

### Corrigido (sync, branch `fix/politica-assinatura`)

- `formal/`: `Sync.lean` e `Policy.lean` sem a exceção de `paranoia`: afrouxar, ou mudança indeterminada, sem a segunda assinatura nunca aplica, em postura nenhuma (`second_signature_required`, `one_signature_cannot_loosen`, `single_signer_cannot_loosen_in_two_bundles`); a regra revogada fica como contraexemplo (`old_single_signer_two_bundles_loosen`). 290 teoremas.
- `go/cpsync`: no reinício o bundle gravado passa pela regra de hoje. Recusado (afrouxamento com uma assinatura, chave que o piso não conhece mais, qualquer motivo), não vale, e o gate não volta calado ao arquivo local: ficam as revogações e a postura paranoia gravadas, rotas em enforce recusam como em política vencida e sai `cpsync.stored_refused` como alarme, até chegar bundle que passe.
- `go/cpsync` (quinta revisão): o reinício confere o bundle gravado contra a âncora (último bundle aplicado com as duas assinaturas, `anchor.json`), e não só contra o arquivo local: um bundle de uma assinatura aceito depois dela não trava o gate no reinício. Em espera, os bundles seguintes são conferidos contra a referência com a versão, a paranoia e as revogações do gravado (rollback ou tirar qualquer um pede as duas assinaturas). `bundle.json` sumido com âncora ou registro de mudanças fica em espera (`store.MISSING`). Em espera, o mesmo bundle servido de novo sai da espera quando passa (âncora, relógio que voltou ao normal); rotas do gravado que só apertam entram na referência; `bundle.json` é gravado antes da âncora.
- CLI (`possessio sync verify`, `doctor`): mesma regra do `go/cpsync`. Backend implícito é o id da rota; rota nova sem destino comprovado (fora de qualquer rota só com origem padrão e backend `default`; por cima de outra, mesmo destino e cobertura) e troca de vínculo de chave JWKS mantida são indeterminadas; afrouxar ou indeterminado pede sempre a segunda assinatura, também em paranoia; piso com `underAttackLoosening` diferente de `two` é recusado; no `doctor`, o bundle gravado passa pela regra de hoje: sem a segunda assinatura (ou recusado por qualquer motivo) sai como erro em `sync.bundle`, dizendo que ele não vale, que o gate não volta ao arquivo local, o que fica dele (revogações e postura paranoia, só com a assinatura de controle e a organização certas) e que as rotas em enforce recusam até chegar bundle que passe. Como no `go/cpsync`, o `doctor` lê a âncora (`anchor.json`, no diretório do bundle gravado) se existir: conferida contra o arquivo local, se passa e tem assinatura local, é contra ela que o bundle gravado é conferido (o gravado igual à âncora vale como a âncora); âncora inutilizável sai como aviso `sync.anchor`; bundle gravado ausente com âncora válida é erro em `sync.bundle` (`store.MISSING`), não "roda com a configuração local".

### Corrigido (CI, branch `fix/ci-codeql-gate-test`)

- `tools/ci/test/codeql-gate.test.sh` procurava `tools/release/codeql-gate.ts` ao lado do próprio script. No merge-check a CI da main roda de uma cópia que só tem `tools/ci`, então o teste falhava (2/5) na rodada da base de toda branch e travava a fila depois da 51df3dd. Agora procura na árvore em teste primeiro.

### Corrigido (Actions, branch `ci/actions`)

- `.github/workflows/ci.yml`: sem base útil (push que cria a branch, base igual a HEAD ou fora do histórico, como depois de um push forçado) o plano roda todas as lanes, em vez de um diff vazio que deixava go, fuzz, formal e as outras de fora. CodeQL: Go em build manual (`build-mode: none` não existe para Go), `actions: read` no job e envio ao code scanning só no repositório público; sem envio, o SARIF passa por `tools/release/codeql-gate.ts --min-severity medium` e achado médio ou maior fora de `codeql-accepted.json` reprova. Teste em `tools/ci/test/codeql-gate.test.sh`, rodado na lane policy.

### Alterado (licença, branch `feat/agpl-licenca`, S-0049)

- Licença por caminho: lado servidor em AGPL-3.0-only, SDKs de cliente (iOS, Android, web, React Native, Flutter) e build Gradle da raiz em Apache-2.0. `LICENSE`, `LICENSES/`, `NOTICE`, `LICENSING.md`, metadados POM e OCI, pacotes do sensor e a política da CI seguem a divisão. A S-0049 substitui o open core da S-0008.

### Adicionado (licença, branch `feat/agpl-licenca`)

- `go/license` e `possessio-gate`: token de licença conferido offline contra a raiz embutida, avisos que nunca mudam uma decisão, medição de aparelhos ativos (HyperLogLog) e de aplicações protegidas, renovação e relatório pelo mTLS do sync (`spec/suite/licensing.md`, BK-LC01..LC34, ST-550..ST-560).

### Alterado (CI, branch `chore/deps-allow-xnet`)

- `tools/ci/go-deps-allow.txt`: `golang.org/x/net` entra na lista de dependências diretas permitidas, para o laboratório do browser-sign usar `golang.org/x/net/websocket` no lugar do handshake manual com SHA-1 (e sem `#nosec`). O módulo já vinha como indireta via grpc (v0.62.0; o osv-scanner não acusa vulnerabilidade).

### Terceira rodada da revisão independente (branch `fix/gate-limites-e-rota-mista-sem-vinculo`)

- Gate e módulo DBSC (Go): as correções anteriores de `Authorization` e cookie repetidos olhavam no máximo oito candidatos e ignoravam o resto; nove valores de enfeite na frente escondiam de novo o token com `cnf`, o token do usuário com aparelho e a sessão vinculada. Passar do limite agora conta como vinculado.
- Rota mista `dbsc-or-dpop` (Go): pelo caminho do token, um token ao portador com proof de uma chave qualquer passava em `enforce`. Vale agora a mesma regra da rota `dpop` (`binding.UNBOUND_TOKEN`).
- Cabeçalhos simples (BK-X14): o backend que não verifica a asserção recebe `X-Possessio-Checks` (`passed` ou `failed`); sem isso o resultado das checagens só chegava a quem lê o `Possessio-Context`.
- A lane `contract` confere se a tabela de rastreabilidade das ameaças está em dia.
- Três casos novos no contrato do gate (141 no arquivo) e testes em Go que falham antes da correção.

### Corrigido (preparo da máquina da proteção, branch `fix/host-prepare-so-novo`)

- `host-prepare.sh`: achados da bateria de SOs de lançamento (Ubuntu 22.04 de abril de 2022, nunca atualizado). (1) Depois do reinício pedido pelo `update`, a atualização automática de segurança segura a trava do apt e o `prepare` seguinte falhava com "repositório inacessível"; agora espera a trava até 10 minutos (`DPkg::Lock::Timeout`, `ZYPP_LOCK_TIMEOUT`) e a mensagem diz as duas causas possíveis. (2) No 22.04 o apport é só script SysV; o harden olhava só a unidade systemd, deixava o apport ligado, e o `fs.suid_dumpable=2` voltava no boot e bloqueava o host depois do `apply`. (3) Docker instalado depois do `prepare` deixava o daemon sem a linha de base; o bloqueio `host.docker` agora diz para rodar o `prepare` de novo.

### Corrigido (possessio-waf, branch `fix/waf-metodos-rest`)

- `possessio-waf serve -allowed-methods GET,HEAD,POST,OPTIONS,PUT,PATCH,DELETE` e `waf.Config.AllowedMethods`: a lista de métodos do CRS (regra 911100) passa a ser configurável. Com o padrão do CRS (GET, HEAD, POST, OPTIONS), o WAF em enforce recusava PUT, PATCH e DELETE legítimos de qualquer backend REST; a bateria de aplicações legadas mediu isso no Juice Shop (remover item do carrinho, 6 % do tráfego legítimo em monitor). Só os métodos que o Envoy de referência repassa são aceitos, GET é obrigatório e a lista vazia mantém o padrão do CRS; ataques dentro de PUT e DELETE continuam bloqueados.

### Adicionado (história do aparelho, S-0043, branch `feat/device-history`)

- `go/history` e `possessio-history`: linha do tempo de no máximo 24 horas por aparelho e por sessão, só com metadados pseudonimizados (HMAC-SHA-256 com a chave do cliente, id de chave e rotação), nunca corpo; trilha `go/audit` encadeada no todo e por sujeito, ancorada no log de decisão, com checkpoints ao SIEM; congelamento assinado (Ed25519) no alerta (sinal de caminho alto, WAF interrompeu, desvio para o engano, bloqueio de saída do sensor, operador) com retenção própria de 90 dias; CLI `run`, `query`, `freeze`, `verify`, `export`, `pseudonym` (reidentificação por candidato, auditada), endpoint administrativo só leitura com mTLS e auditoria de cada acesso (BK-DH01..DH20, ST-400..ST-409, ST-416, ST-417).
- `go/history/vault`: cofre de evidências do engano, sessão inteira do atacante cifrada por sessão (AES-256-GCM, chave de dados envelopada pela chave do cliente), encadeada sobre o texto cifrado, com tetos, retenção de 90 dias e leitura só com concessão de outra pessoa de até 8 horas; resumo do ataque e candidatos `block_route` em monitor para o guard; `zone.StartRecording` liga a zona ao cofre; o cofre nunca grava valor de cabeçalho de credencial (Authorization, DPoP, Cookie, Possessio-Context, provas e passes do gate) e mascara query, caminho e corpo com cara de segredo, e o export passa a evidência pela mesma máscara (BK-EV01..EV10, ST-410..ST-415, ST-418, ST-419).
- Gate: feed de histórico opcional (`POSSESSIO_HISTORY_FEED_FILE`) com o caminho normalizado e os nomes da query, fora do caminho do pedido; o log de decisão continua sem caminho (BK-DH19). Envoy de referência: `duration`, `bytes_in`, `bytes_out` e `peer_cert` no access log.
- Telemetria: `inputs.history` e os eventos `history.*` no catálogo (BK-T80). Console: tela "História do aparelho" (BK-CO27). `go/audit`: `AppendLine`, `MaxSegmentAge`, `Rotate`, `RotateOlderThan`, `RetainBytes`; a rotação que falha deixa a trilha no segmento atual.
- Lean: 16 teoremas em `Suite/History.lean` (287 no total). Contrato: `spec/contract/device-history-cases.json` (118 casos, `tools/contract/generate-history.ts`).
### Resultado das checagens no `Possessio-Context` (branch `feat/assercao-com-resultado`)

- A asserção ganhou o claim `checks` (BK-X10), no gate e na integração JVM: `passed` quando todas as checagens passaram, `failed` quando o pedido foi repassado em `monitor` ou `off` com alguma checagem recusada ou sem resposta. Antes o backend não tinha como distinguir os dois casos, e em `monitor` a asserção levava o `jkt` de uma chave que o gate não tinha conferido contra o cadastro. As bibliotecas do backend expõem a diferença (`pcontext.ChecksPassed`, e `VerifiedContext.checksPassed()` na integração JVM); asserção sem o claim conta como não conferida. O contrato do gate passa a exigir o claim em todo `allow` e `monitor-allow`, e ganhou um caso em `off` (138 casos no arquivo).
- Aceite do CodeQL para a chave RSA de 1024 bits gerada de propósito em `go/server/clientcert_test.go`, como os dois aceites iguais que já existiam.

### Adicionado (contenção no servidor legado, S-0037, branch `feat/egress-heal`)

- Sensor aprende, sem privilégio, os destinos de saída do host (amostragem de `/proc/net/tcp(6)`, executável dono quando legível), com fases collect/apply, `learned` em 3 dias distintos, `established` com 30 dias, revisão para períodos com alarme de integridade e remoção após 90 dias; envia `egress_learned` uma vez por dia e `egress_blocked` com as linhas do fence lidas dos logs (BK-N200..N205, BK-N217).
- `possessio-fence` ganha a capacidade `egress`, ligada à parte: cadeia `POSSESSIO-FENCE-EGRESS` / tabela `inet possessio_fence_egress` / regras netsh próprias no gancho de saída, política por postura (`normal`, `paranoia`), metadados de nuvem e resolvedores estranhos sempre bloqueados, nomes resolvidos pelo próprio fence só pelos resolvedores configurados com TTL de 60 s a 1 h, simular antes, recusa quando um destino `established` seria bloqueado, afrouxar com motivo e duas assinaturas em `paranoia`, confirm e rollback por saúde (BK-N210..N219).
- Binário novo `possessio-heal` (opcional, root, só Linux): lista boa trocada só por aviso de release assinado, "congelar agora" só em `paranoia` com a diferença mostrada antes, quarentena por rename com registro, restauração conferida da cópia boa a cada 10 s no máximo, descongelar com duas assinaturas, thaw local; tudo por `openat` com `O_NOFOLLOW`, sem seguir links nem executar nada (BK-N220..N243). Pacotes deb/rpm/apk/tar e unidades systemd/SysV/OpenRC.
- Coletor de referência: `-heal-dir` (fila de comandos do heal e listas por hash) e alarmes `egress_blocked`, `egress.new_internal`, `heal_refused`, `heal_acted`, `heal_thawed_locally`, `heal_quota` (BK-N250, BK-N251).
- `test/egress.sh` (iptables 1.4.7 real em `centos:6`) e `test/heal.sh` (binário real e testes do `LinuxFS` em `centos:6`).

### Corrigido (branch `feat/egress-heal`)

- `strictjson`: profundidade máxima de 10000; com as toolchains legadas (Go 1.20.14 e 1.23.12) 4 MiB de `[` estouravam a pilha (BAT-SEN-08).

### Adicionado (instalador interativo, S-0040, branch `feat/container-installer`)

- `deploy/container/bootstrap.sh` (comando de entrada que confere a assinatura do pacote antes de executar qualquer coisa) e `wizard.sh` (nove etapas com barras de progresso, perguntas do antigo assistente, arquivo de respostas, resumo das camadas e link da passkey), `lib/ui.sh`, `vault-local.sh`; coletor, console, log de decisão do gate e camada de runtime do L7 (2750, grupo 1729) no perfil de produção (BK-CD60..CD68).
- Máquina da proteção só em sistemas de uma lista fechada, sem opção de forçar (BK-CD11); Alpine e Fedora ficam de fora.
- Sensor: evento `os_updates` com fim de suporte do SO e atualizações pendentes, só leitura (BK-N270..N274); o coletor alarma `os_unsupported`.

### Corrigido (homologação em Ubuntu, Rocky, openSUSE e Alpine, 2026-11-30)

- 16 defeitos achados em VMs reais: respostas ignoradas, pacote sem a política do Vault e com data no futuro, PATH do sudo no RHEL, .dockerignore que o Podman não entende, contexto SELinux de /run, nome curto de imagem no Podman, selinux-enabled antes do hardening, sshd_config, auditd e daemon.json do openSUSE, apport religando suid_dumpable, SSH sem o túnel local da console, kptr_restrict que impede o Tetragon.

### Console de gerenciamento, fatia 9 (branch `feat/console`, S-0041)

- Entrada pela empresa (OIDC, opcional): fluxo de código com PKCE e cliente confidencial, ID token conferido pelo verificador JWKS do servidor, tentativa presa ao navegador; só entra a conta que vinculou a identidade entrando com a passkey; vínculo e desvínculo na tela de operadores; `-oidc-issuer`, `-oidc-client-id`, `-oidc-client-secret-file`, `-oidc-acr`, `-oidc-label` (BK-CO24..CO26, ST-420..426).

### Console de gerenciamento, fatia 8 (branch `feat/console`, S-0041)

- Tela Proteções edita exigência e modo de cada rota, confere a mudança com as regras do plano de controle e entrega `policy.json` e o comando `possessio sync sign`, avisando quando afrouxar exige a segunda assinatura; `-sync-bundle` (BK-CO23).

### Security (branch `fix/reonboard-recovery-hmac`)

- Re-onboarding (BK-O92): o código de recuperação do suporte passa a ser guardado como HMAC-SHA-256 com a `PseudonymKey` da implantação (domínio `possessio-recovery/1`), não mais como SHA-256 puro; quem lê o mapa de códigos não consegue testar candidatos sem a chave. Achado do CodeQL. `Pseudonym` e o código de recuperação usam o mesmo helper `keyedDigest`; o pseudônimo não muda.

### Anti-downgrade para quem já teve aparelho (branch `fix/aparelho-ja-vinculado`)

- BK-X3 como a especificação diz ("já foi vinculado"): o cadastro passa a responder que o usuário tem vínculo também quando o aparelho dele está revogado ou suspenso (consulta do gate, leitores do cadastro, cadastros em memória). Antes só contava aparelho ativo, e revogar o único aparelho do usuário devolvia o token dele ao caminho sem prova em `monitor` e `off`. A matriz de vínculo ao aparelho ganhou o usuário com aparelho revogado (282 casos).

### Rota mista `dbsc-or-dpop` e modelo da política (branch `fix/formal-policy-e-rota-mista`)

- Corrigido no gate (BK-X3): na rota `dbsc-or-dpop`, um pedido com credencial DPoP válida (de qualquer conta) e o cookie de uma sessão DBSC vinculada, sem a prova da sessão, passava em `enforce` e o cookie seguia para o backend. A primeira correção da rota mista contava a sessão como vínculo, mas a prova exigida era só a do token. Agora, no caminho do token, a sessão vinculada que vem junto também tem de trazer a prova dela; com o módulo de sessão fora do ar o pedido não passa.
- Corrigido nos dois gates: pelo caminho da sessão (sem cabeçalho `DPoP`), a rota mista recusava com `token.MISSING` um navegador que só tem a sessão. O token só é exigido no caminho do token.
- Gate, cinco falhas achadas por revisão repetida do código, todas com teste que falha antes da correção: (1) token com `cnf` num `Authorization` repetido, separado por tab ou com vírgula passava sem proof em `monitor` e `off`; (2) na rota com aparelho, o cadastro não era consultado quando o token não pôde ser verificado (JWKS fora do ar, assinatura inválida, `Authorization` repetido), e o usuário com aparelho passava em `monitor`; (3) no módulo DBSC em Go, cookie da aplicação repetido escondia a sessão vinculada; (4) cabeçalhos de identidade escritos com sublinhado não eram removidos; (5) no sync, tirar um certificado de `crl.revoked` não contava como afrouxamento e passava com uma assinatura. Mais duas: (6) uma rota nova por cima de uma existente, com outra origem ou outro backend, passava com uma assinatura; (7) a entrada do `jti` no cache de replay podia vencer até 999 ms antes de o proof deixar de ser aceito. Seis casos novos no contrato do gate (137 no arquivo, 98 deles de decisão) e cinco no do sync (86).
- `formal/`: dois contraexemplos reescritos com o enunciado que a prosa afirma (`single_signer_loosens_without_local_signature`, que compara os dois pisos no mesmo par de bundles, e `old_request_allowed_new_request_denied`, que difere da correção numa definição só); o README deixa de dizer que o replay vale "com qualquer configuração" e que o vínculo do aparelho no gate não é modelado. 271 teoremas.
- `Gate.lean`: a rota mista passa a ter a prova da sessão como fato; as duas versões erradas ficam como contraexemplos. `Policy.lean`: `loosening_needs_two_parties` ganha a exceção de `paranoia` como hipótese (o teorema sem ela era falso para o piso padrão). 269 teoremas.
- Achados pela segunda rodada da revisão independente.

### Provas em dia com o código e ligação executada entre modelo e código (branch `fix/formal-modelos-em-dia`)

- `Sync.lean` ganhou a postura e o piso `underAttackLoosening` (BK-R18): o teorema de que uma assinatura não afrouxa passa a ter a exceção de `paranoia` escrita, e `single_signer_two_bundles_loosen` registra o que ela custa com o piso padrão (quem tem só a chave de controle entra em `paranoia` com um bundle e afrouxa com o seguinte).
- `Fence.lean` segue o código atual: `confirm` atrasado recusado com rollback na hora, e rollback que repõe a regra confirmada anterior (P-B, P-C). Ao refazer o modelo apareceu um defeito, corrigido em `go/sensor/internal/fence` com teste: um `confirm` repetido sobre regra já confirmada, enviado depois da janela, removia a regra.
- `Gate.lean` passa a calcular `bound` a partir do cadastro e da sessão DBSC, em vez de recebê-lo pronto, com o anti-downgrade provado sobre esses fatos e os dois contraexemplos do cálculo anterior guardados como teoremas.
- `formal/Oracle.lean` (`lake exe oracle`): o modelo decide o esperado de casos gerados. `spec/contract/validator-order-cases.json` (118 casos, cada falha e cada par de falhas do validador; roda no gate e na integração JVM pelo runner neutro, na lane `contract`) e `spec/contract/gate-device-matrix-cases.json` (216 casos de vínculo ao aparelho; testes do gate). O `check.ts` falha quando os casos versionados não são o que o modelo decide.
- `Audit.lean` lista os teoremas a partir do ambiente do Lean; o `check.ts` confere a contagem com os fontes e recusa `axiom`, `opaque`, `unsafe`, `native_decide` e `implemented_by`. 266 teoremas.
- A lane `formal` passa a rodar também quando muda o código modelado (`go/server`, `go/gate`, `go/cpsync`, fence, `java/server`) ou o contrato.

### Keycloak opcional também no Kubernetes e no Tetragon (branch `feat/keycloak-opcional-k8s`, S-0018 1A)

- Kubernetes: o Keycloak saiu da base e virou o componente `k8s/components/keycloak` (Deployment, NetworkPolicy e as regras de Envoy, gate e enroll por patch). O overlay de produção traz a linha comentada para incluí-lo.
- Tetragon: as políticas do Keycloak passam para `tetragon/optional/keycloak/{monitor,enforce}`, fora do conjunto padrão aplicado com `kubectl apply -f monitor/`.

### Console de gerenciamento, fatia 7 (branch `feat/console`, S-0041)

- Telas Painel, Rotas e modos e WAF com dados do log de decisões do gate (`-gate-log`, corrente conferida) e do log do possessio-waf (`-waf-log`), usando os leitores da telemetria; rotas e modos de `-gate-config` (BK-CO22).

### Anti-downgrade pelo cadastro e pela sessão com proof de outra chave (branch `fix/gate-antidowngrade-proof-de-outra-chave`)

- Corrigido no gate (BK-X3): numa rota `dpop+device` em `monitor` ou `off`, um token sem `cnf` de um usuário que tem aparelho registrado era recusado sem proof, mas passava quando o pedido trazia um proof DPoP de qualquer outra chave, porque o cadastro só era consultado quando não havia proof. Agora, sem aparelho conferido para o usuário, o cadastro é consultado com ou sem proof; sem resposta do cadastro o pedido não passa.
- Mesma forma na rota `dbsc-or-dpop`: um cabeçalho `DPoP` qualquer tirava da conta a sessão DBSC vinculada. O módulo DBSC passa a dizer se a sessão existe também no caminho do token.
- Contrato do gate: 3 casos novos (`monitor-user-with-device-other-key`, `off-user-with-device-other-key`, `monitor-registry-down-with-proof`), 131 no total. Testes de comportamento novos no gate para a rota `dbsc-or-dpop`.
- Achado pela revisão independente (rodada 1); nem as provas em Lean (o modelo recebe "vinculado" como entrada) nem o contrato nem a bateria cobriam o caso.

### Matrícula de agentes pela console (branch `feat/console`, S-0042 proposto)

- `possessio-sensor enroll`: chaves geradas no servidor, pedido ao coletor com código de uso único e espera da aprovação; grava o certificado de cliente quando o coletor emite.
- `possessio-collector -enroll-dir` (TLS passa a verificar certificado se houver, exigido por caminho), `-enroll-ca-cert/-enroll-ca-key` (CA mínima opcional, certificados de 30 dias).
- Console: tela Cadastrar servidores (código, pendentes, aprovar/recusar com impressão, pacotes com SHA-256), BK-CO21. Requisitos BK-AE01..AE08, ameaças ST-383..ST-389.

### Login padrão sem Keycloak (branch `docs/idp-padrao-interno`, S-0018 1A)

- Perfil de produção em Compose sem Keycloak: a passkey é verificada pelo gate, o aparelho pelo `possessio-enroll` e o token vem do IdP do cliente. O Keycloak passa para `compose.keycloak.yaml`, somado pelo `start.sh` só com `POSSESSIO_IDP=keycloak` (`install.sh apply --idp keycloak`). Memória recomendada cai de 8 para 6 GiB no padrão (limites somam 5,75 GiB).
- Arquitetura, IdP e README da entrega em contêiner mostram o padrão interno, o Keycloak como opcional, step-ca como CA padrão (EJBCA opção) e gate e enroll em Go.

### Console de gerenciamento, fatia 5 (branch `feat/console`, S-0041)

- Sensor: evento `flows` a cada varredura com as conexões agregadas por sentido, par e porta de serviço, só leitura, sem root, loopback fora (BK-N106); o coletor repassa.
- Console: tela Mapa com aplicações do gate (`-gate-config`), o gate (`-gate-sources`), os servidores com sensor e os hosts que eles viram; só ligações observadas (BK-CO20).

### Console de gerenciamento, fatia 4 (branch `feat/console`, S-0041)

- Postura no bundle assinado (`policy.posture`, BK-R18) no gate e na CLI, `possessio sync sign --posture`, gate escrevendo a postura verificada na camada de runtime do possessio-l7. Em paranoia uma assinatura afrouxa (piso `underAttackLoosening`, padrão `one`; risco aceito ST-382); sair exige duas. Contrato com 81 casos.
- Console: selo de postura e botão "Estou sob ataque" na barra superior (BK-CO17), papéis admin e aprovador (BK-CO18), visual da console de estudo com temas claro e escuro e barra lateral recolhível, wizard trocado por "Instalação (só leitura)" (BK-CO19).

### Console de gerenciamento, fatia 3 (branch `feat/console`, S-0041)

- Tela SIEM e syslog: adicionar, editar, pausar, retomar, validar, testar e excluir destinos pela API da telemetria, com o operador registrado nas duas trilhas (BK-CO16).
- Telemetria: `pause` e `resume` de destino (BK-T78) e autor delegado por cliente confiável em `panel.delegating_clients` (BK-T79).
- Coletor: `-chain-state` guarda a cabeça das cadeias entre reinícios. Teste local ponta a ponta com a telemetria real.

### Console de gerenciamento, fatia 2 (branch `feat/console`, S-0041)

- Trilha de auditoria da própria console (`go/audit`, checkpoints com chave própria) e tela que confere corrente e assinaturas desta trilha e das de `-audit-dir` a cada abertura (BK-CO14).
- Tela de operadores: contas e passkeys da console com revogação (a última passkey fica) e chaves de operador e quórum relatados por cada fence (BK-CO15). O fence passa a mandar o relato `policy` na partida, repassado pelo coletor.
- Ameaças ST-380 e ST-381.

### Adicionado (entrega em contêiner, S-0040, branch `feat/container-delivery`)

- Entrega da pilha de proteção em contêiner (`spec/suite/container-delivery.md` 0.2.0, BK-CD01..CD52, ADR S-0040 aceito pelo mantenedor em 2026-11-29 quanto à forma de entrega, à trava do SO e à variante A do servidor legado): imagens da suíte para `linux/amd64` e `linux/arm64` sem emulação de CPU (`deploy/container/images/go-service.Dockerfile` com alvos gate, waf, telemetry, console e collector; `--platform=$BUILDPLATFORM` nos Dockerfiles JVM, CLI e Keycloak), `build.sh` (bases multiplataforma conferidas, `release.env` por digest) e `bundle.sh` (pacote determinístico com SHA256SUMS).
- `deploy/container/install.sh` (POSIX sh, testado em sh e dash): detecta CPU, distribuição, runtime (Docker ou Podman com Compose v2 pelo socket), LSM pelo que o runtime aplica, seccomp, cgroups, eBPF/Tetragon, Falco e Shirudo, cosign, relógio, memória e porta; `apply` carrega os perfis AppArmor em enforce ou aplica contextos SELinux, instala o seccomp da borda, diretórios com o dono certo, `host.env`, políticas standalone do Tetragon, cosign fixado por SHA-256 e a unidade systemd.
- `deploy/container/host-prepare.sh` (`install.sh prepare`): obriga, na máquina da proteção, aplicar todas as atualizações, reiniciar quando o kernel muda e aplicar a linha de base (sysctl, SSH, módulos, auditd, atualização automática, relógio, LSM, firewall, core dump, daemon do Docker) antes de liberar a instalação.
- `verify.sh`: modo `key-offline` (chave fixada, sem log de transparência) para rede isolada; `start.sh` lê `host.env` e `release.env` (só chaves conhecidas), recusa LSM fora dos perfis da suíte e `DOCKER_HOST` por TCP, e ganhou `--down`; Tetragon: políticas `standalone` por binário para fora do Kubernetes.
- Ameaças ST-360..ST-369 no modelo da suíte.

### Corrigido (homologação da entrega em contêiner, 2026-11-29)

- Perfil Compose de produção: o PostgreSQL recebia `postgres` duas vezes (a imagem já tem o ENTRYPOINT); o seccomp do possessio-waf não tinha `statx` e `openat2`, que o runc usa antes do `execve` (o contêiner não subia num kernel real). Primeira subida completa do perfil numa VM: Envoy, WAF e gate em mTLS, chave de asserção no Vault Transit, Redis e PostgreSQL em mTLS, perfis AppArmor em enforce.

### Console de gerenciamento, fatia 1 (branch `feat/console`, S-0041 proposto)

- `possessio-console` (`go/console`, `go/cmd/possessio-console`): servidor web local de gerenciamento, só biblioteca padrão. Entrada por passkey com verificação do usuário (verificador WebAuthn próprio, ES256 e EdDSA, atestação `none`), primeiro operador por link de uso único impresso na partida, convite do próximo por operador logado, sessões de 30 min ociosas e 8 h no máximo, Host exato, POST só da própria origem, CSP sem script inline, auditoria em JSON. Nenhuma chave de assinatura de operador na console.
- Tela de sensores com dados reais do coletor (servidores, último batimento, corrente de lotes conferida, eventos e recusas); as outras 22 telas do desenho aparecem como indisponíveis, com o componente e o estado do código, sem dado inventado. Interface em inglês e português.
- `possessio-collector`: `-out` (0600, fsync por linha, rotação em `-out-max-bytes`, reabertura por SIGHUP), metadados do batimento em `host` e `claimed_sensor` nas recusas. `go/sensor/test/feeder` e `go/console/test/local-e2e.sh` para o teste ponta a ponta local.
- Tela do fence: situação de cada porta pelos relatos do próprio fence e o próximo comando `possessio-fence sign` montado para o operador assinar com a própria chave; o coletor passa a registrar `command_seq`.
- Requisitos BK-CO01..CO13 e ameaças ST-370..ST-379 em `spec/suite/console.md`.

### Adicionado (sync do plano de controle, M7, branch `feat/control-plane-sync`)

- Sync do plano de controle (`spec/suite/control-plane-sync.md` 0.2.0, BK-R10..R17, ADR S-0024 aceito pelo mantenedor em 2026-11-29): bundle JWS ES256 em serialização JSON geral, payload canônico (RFC 8785 restrita), delegação assinada pela raiz fixada, ordem fixa da verificação com motivos tipados, regra de afrouxamento (modo, `require`, step-up, `acr`, rota nova sobreposta, CA de aparelho ou chave do IdP nova) e piso local na configuração do gate.
- `go/cpsync`: verificador puro, pull HTTPS com mTLS e org tirada do certificado do gate, `bundle.json` com escrita atômica, executor com prazo, teto local e alarme `cpsync.stale`, registro de mudanças encadeado (BK-R15), telemetria upstream opt-in só com contagens (BK-R16) e extensão de CRL (`mtls.REVOKED`). Sem dependência nova.
- Gate: configuração em ponteiro atômico (`ApplyPolicy`, política nova sem reiniciar), 503 `unavailable.POLICY_STALE` nas rotas `enforce` com política vencida, eventos na mesma cadeia do log de decisão; `cmd/possessio-gate` liga o sync atrás de `POSSESSIO_SYNC_CONFIG`, desligado por padrão.
- CLI: `possessio sync sign` (a partir do `possessio-gate.json`, com `--bundle --second-signer` para a segunda assinatura), `sync delegate`, `sync verify` e as checagens `sync.floor` e `sync.bundle` do `doctor`; o verificador da CLI dá a mesma decisão que o do gate nos 68 casos de `spec/contract/control-plane-sync-cases.json` (`bun tools/contract/generate-sync.ts`).
- `possessio-updater`: `BundleRollout` leva o bundle pelo canário do S-0012 (portas `BundleVerifier` e `BundlePublisher`), nunca com binário (BK-R17) e nunca automático quando muda confiança (BK-U12).
- Ameaças ST-48..ST-50 marcadas como implementadas; ST-170 (estado apagado volta o piso de rollback) e ST-171 (chave de IdP ou CA de aparelho injetada) no modelo da suíte.

### Adaptadores de gateway e terminador TLS (branch `feat/gateway-adapters`, S-0023)

- `go/adapter`: núcleo de tradução comum (traduz e nunca decide; descarta `Possessio-Context`, `X-Possessio-*`, `Possessio-*` e XFCC de chamador sem borda; erro do gate vira `503 unavailable.GATE` sem modo), `ext_authz` v3 gRPC movido de `go/gate`, e listener HTTP de decisão com `/v1/check` (campo `tls` para callouts), `/v1/authz` (Envoy `http_service`) e `/v1/auth-request` (nginx). Os 57 casos `gate` do contrato rodam através dos adaptadores (BK-X30, BK-E34..E36).
- Kong: plugin Lua fino que chama `/v1/check` (`deploy/adapters/kong`, testado com LuaJIT). Sensedia: núcleo do callout e exemplo de interceptor (`deploy/adapters/sensedia`, testado com bun).
- CLI: `possessio edge render --target envoy|nginx|kong|f5xc` gera o terminador TLS da borda (mTLS com CA e CRL sem IDP, certificado por host e por rota, remoção de identidade forjada, XFCC confiável, ligação ao adaptador, falha fechada), com golden por alvo e `tools/edge/validate.sh` (BK-L46..L49).

### Telemetria e auditoria (branch `feat/telemetry`, S-0019 proposto)

- `possessio-telemetry` (`go/telemetry`, `go/audit`, `go/cmd/possessio-telemetry`): evento único `possessio.telemetry/1` com JSON Schema, lista de permissão por tipo, pseudônimos HMAC por tenant, barramento que nunca bloqueia o gate, trilha encadeada por hash com checkpoints Ed25519 exportados ao SIEM, syslog RFC 5424 em JSON, CEF ou LEEF 2.0 por TLS (padrão), TCP com contagem de octetos ou UDP, fila e spool por destino, API do painel para os destinos (If-Match, JSON estrito, segredos por referência, toda mudança auditada e anunciada ao destino antigo antes de valer), ingestores do Tetragon, do Coraza, do coletor e do log de decisão do gate (incluindo os eventos `cpsync.*`). Regras BK-T10..T77, testes TT-01..TT-22, ameaças ST-142..ST-154 (ST-154 risco aceito pelo mantenedor). Sem dependência nova: só biblioteca padrão e o `jsonstrict` do módulo.
- Gate: `gate.VerifyChain` delega a `audit.VerifyChain`; o fuzz achou pânico de índice numa linha terminada em `,"hash":"}`, corrigido. `POSSESSIO_DECISION_LOG_FILE` grava o log de decisão num arquivo.

### PKI e matrícula em Go (branch `feat/go-pki-enroll`, S-0015 §14)

- `go/pki` e `go/enroll`: PKI, CRL e matrícula, com vetores de referência (`go/{pki,enroll}/testdata/reference-vectors.json`): `tbsCertList` da CRL, fragmento do `ca.json`, JWK, PEM do CSR, auditoria canônica e encadeada e `device_id` iguais byte a byte. A CRL publicada continua sem IDP (BK-A23), com teste contra o step-ca real.
- Matrícula com atestação depois do certificado instalado (achado do SDK, App Attest no iOS): estado `pending_attestation`, inativo no gate, prazo de 5 min (no máximo 10), revogação na varredura sem atestação válida (ST-190). `deploy/sql` ganha o estado, a causa `attestation_missing` e a coluna `attestation_due_at`.
- Go mínimo 1.27.4 no `go/go.mod` e job `go` na CI; `golang.org/x/net` v0.62.0 (GO-2026-6866, GO-2026-6860). Ameaças ST-190..ST-192.

### Segurança (avaliação de 2026-11-28, branch `fix/enforce-blockers`)

- **A1** guard: o corpo é lido para os patches mesmo quando a checagem de caminho ou query do contrato parou antes; corpo que não se pôde ler (só cabeçalhos, chave JSON repetida, formulário ambíguo) conta como acerto do patch em `enforce` (ST-117). Contrato `off` numa rota não desliga mais o patch em `enforce`; só a aplicação inteira em `off` (P-E).
- **A2** gate: rota `dpop+device` com token sem `sub` falha com `device.NO_SUBJECT` (403), e a chave ainda é procurada no cadastro para o anti-downgrade (ST-116).
- **A3** gate: o normalizador recusa escape inválido e escape de caractere não reservado (`%74`); a rota casa sem caixa e sem barra final, e rotas que colidem na caixa não carregam (`config.ROUTE_AMBIGUOUS`) (ST-115).
- Gate roda os 96 casos de `gate-cases.json` (eram 83; 57 `gate`, 18 `gate-config`, 21 `context`), com `issuer` e `audience` do token obrigatórios na configuração (R9), `setAt` no futuro recusado (`config.MODE_SET_AT`, R10), verificador do `Possessio-Context` (`go/pcontext`), log de decisão JSON encadeado por hash (R5) e observação de vínculo fora do caminho da requisição, com timeouts abaixo dos 250 ms do `ext_authz` (R4).
- `possessio-enroll` grava o cadastro em PostgreSQL (`PostgresEnrollmentStore`, `deploy/sql/enroll-write-side.sql`), com registro e auditoria encadeada na mesma transação (R6).
- Fence: rollback volta à regra confirmada anterior (P-B, ST-110) e `confirm` atrasado é recusado com rollback imediato (P-C, ST-111).
- Guard no gate (`go/guard`): contratos, ambiguidade, patches virtuais com a correção do A1 e do P-E, pacote assinado com duas pessoas para alargar e `GateExtension` para o gate. Os testes usam os mesmos recursos das ferramentas de autoria; forma canônica, digest do contrato e bytes do pacote fixados por valores de referência. `Transfer-Encoding` só casa `chunked` em ASCII.
- DBSC no gate (`go/dbsc`): `GateModule` que atende rotas `require: dbsc`; sessão vinculada sem cookie curto recebe o desafio de refresh e não passa nem em `monitor` (BK-X3). Expoente RSA acima de 2^31−1 é recusado.
- Gate: módulos de prova e extensões de decisão (`gate/spi.go`), corpo do `ext_authz` levado ao guard (`with_request_body`; corpo parcial conta como não visto).
- Provas Lean (160 teoremas, eram 150): o patch em `enforce` recusa com o contrato da rota em `off` (P-E) e conta corpo ilegível como acerto (A1); `MODE_SET_AT` limita o modo relaxado a 30 dias da carga; token verificado sem `sub` não passa na etapa de aparelho; caminho aceito nunca é reescrito e o backend o lê igual. Ameaças ST-115 (caminho equivalente), ST-116 (token sem `sub`) e ST-117 (contorno do patch de corpo) no modelo da suíte; ST-112 implementada.
- Desafio anti-robô e pontuação de risco (S-0032, S-0033) no gate da integração: o risco é calculado quando o desafio roda (depois do núcleo, do jti e das extensões) e vai na recusa 429 e na passagem (`gate.Decision.Risk`); `go/adapter/core` deixa os cabeçalhos de sinal chegarem ao gate (o fingerprint TLS só de chamador de borda) e `go/adapter/envoy` escreve pontos e motivos nos metadados dinâmicos do `ext_authz` (o `go/gate/extauthz.go` da `main` fica removido); as conversões de `go/challenge` seguem sem `#nosec`.
- Achados MEDIUM+ do gate e do validador Go zerados para a política "bloquear tudo": erros do Redis tratados (errcheck), status do `ext_authz` limitado a 100–599 (gosec G115), `ecdsa.ParseUncompressedPublicKey` e `PublicKey.Bytes` no lugar de `X`/`Y` deprecados (SA1019), supressão justificada do G101 no nome do cabeçalho XFCC.
- `rust/` e `deploy/gate-rust` saíram da `main` para a tag `spike/s-0015-rust`; `go/passkey` entrou no módulo `go/` (P-F).

### Adicionado

- Sinal de caminho aprendido (`go/flow`, `go/cmd/possessio-flow`, S-0030 aceito): aprende do tráfego permitido por onde uma sessão passa antes de cada ação, por classe de cliente, e devolve um sinal de risco (`low`, `medium`, `high`) quando a ação chega sem esse caminho. Nunca recusa um pedido. Origens apontadas pelo WAF ou em varredura não ensinam. Requisitos BK-F30..F42, testes FT-01..FT-26, ameaças ST-390..ST-397 e a medição no laboratório em `spec/suite/flow-path.md`. Ligado ao gate só em `monitor` (bloco `flow` do `possessio-gate.json`): registra o sinal e não altera a decisão; `enforce` é recusado na configuração até as respostas graduadas existirem.
- Re-onboarding com passkey e postura `paranoia` em Go (`go/reonboard`, S-0018 variante 1A, ainda proposta): postura assinada que só aperta (sair exige assinatura local), endpoints `/.possessio/onboard/*` e `/.possessio/passkey/*` com DBSC obrigatório em paranoia e página de navegador não suportado antes de qualquer formulário, resposta uniforme com atraso mínimo, código de 8 dígitos ao endereço do diretório, matrícula retida para revisão, cookie da aplicação preso à sessão da passkey e à chave DBSC, política de correlação 1 passkey → 1 conta, sinais S1..S8 com teto por conta, relay SMTP com TLS e AUTH obrigatórios. Verificador WebAuthn próprio (`go/reonboard/webauthn`), sem dependência nova, comparado com a go-webauthn fora do repositório. Casos de contrato `spec/contract/reonboard-cases.json` (33, gerados por `tools/contract/generate-reonboard.ts`). Ameaças ST-260..ST-262. Ligado ao gate (reonboard.md §12.1): rotas `"require": "reonboard"` com o `gate.BrowserFlow` de `go/reonboard/gatehost`; aparelho nativo prova DPoP e cadastro antes e nunca cai no navegador; guard, deceive e desafio anti-robô antes do motor; o gate responde no lugar do backend no onboarding, no login e no logout (cliente HTTP da aplicação legada) e encaminha pelo `ext_authz` nas rotas protegidas sem os cookies do Possessio; DBSC do navegador em `/.possessio/dbsc/*`; vários `Set-Cookie` e content-type próprio no Envoy gRPC e no `http_service` (que agora passa o corpo), `response.cookies` no `/v1/check`, nginx `auth_request` falha fechado; postura pela configuração local assinada como `local`; prova de desafio forjada ou repetida vira S5 da sessão. Ficam para depois o armazenamento compartilhado, o membro `posture` no bundle do sync, o motor no `cmd/possessio-gate`, o doctor de DMARC, os adaptadores de diretório, o script da passkey servido pelo gate e o Lean de monotonicidade.
- Limites contra DoS na camada 7 (S-0029 aceito em 2026-11-29, escolhas 1 a 6 na variante A, `spec/suite/l7-dos.md`, BK-L7-01..BK-L7-63, ameaças ST-290..ST-299): `go/l7` gera, a partir dos perfis `normal` e `paranoia`, os blocos `possessio-l7` do Envoy (baldes `local_ratelimit` por endereço, por certificado validado no handshake, por classe de rota `sensitive`/`unknown` e por aparelho validado depois do gate; recusas baratas de cabeçalho, timeout, HTTP/2 e rapid reset; 405 e 413 antes do WAF; breakers no legado e no WAF; overload manager; `Retry-After` em todo 429, 503 e 504), sem cache e sem armazenamento de contadores. A `paranoia` só aperta e chega ao Envoy por uma camada de runtime em disco trocada de forma atômica (`possessio-l7 runtime`), sem camada de admin. O gate devolve a chave do aparelho validado como metadado dinâmico `possessio-device` (só no allow, sem falha); `google.golang.org/protobuf` passa a dependência direta de `go/` (já estava na lista de `tools/ci/go-deps-allow.txt`). O filtro do WAF responde 503 em erro (`status_on_error`). Checagem de deriva em `go/l7/envoy_test.go`; `deploy/lab/l7` com `validate.sh` (Envoy 1.36.2), `run.sh` (429, 503 e paranoia medidos) e `compare.sh` (legado com e sem Possessio).
- Exploração da borda (S-0028 aceito em 2026-11-29, `spec/suite/edge-exploit-hardening.md`, `BK-EX10..EX59`, ameaças ST-220..ST-229, eram ST-210..ST-219 na branch e foram renumeradas na integração porque ST-210..ST-216 são da atestação): o gate verifica de novo o certificado do aparelho (`go/server/clientcert.go`) com recusa por tamanho antes do parse (XFCC 32 KiB, `Cert` 6 KiB, 4 KiB DER por certificado, 16 KiB na cadeia, 2 abaixo da raiz), forma de cada certificado (folha só ECDSA P-256/P-384, CA também RSA 2048 a 4096, só SHA-256/384, sem extensão crítica desconhecida, até 8 SANs e 16 extensões) e cadeia só contra `POSSESSIO_GATE_DEVICE_CA_FILE`, nunca o pool do sistema; produção não sobe rota `dpop+device+mtls` sem a CA. Envoy de referência e de produção com `max_verify_depth: 2`, TLS 1.2 a 1.3, suítes, grupos e assinaturas restritos e limite de cabeçalho; produção ganha o `possessio-waf`. Seccomp e AppArmor próprios para Envoy e WAF (Kyverno, `check-runtime.sh`, Compose) e borda numa rede separada que não alcança CA, KMS/Vault, PostgreSQL nem Redis, conferida por `check-edge-tls.sh`, `check-edge-sandbox.sh` e `check-edge-isolation.sh` na lane `hardening`. Fuzzing nativo de sete parsers pré-autenticação (`FuzzJWS`, `FuzzDPoP`, `FuzzXfcc`, `FuzzClientCert`, `FuzzHTU`, `FuzzNormalizePath`, `FuzzGateXfcc`) com corpus semente em `testdata/fuzz` e lane `fuzz` de 30 s por alvo na CI (crash bloqueia). Prazos de correção de CVE na borda (crítica explorável 72 h, alta 7 d) e patch virtual `possessio-vpatch/1` (`spec/suite/edge-vulnerability-response.md`): pacote assinado em Ed25519 que só aperta, verificado em `go/waf/vpatch` e em `java/updater` com 84 vetores compartilhados, canário em `monitor` e validade de até 14 dias. Lean: 30 teoremas novos em `Suite/EdgeCert.lean` (242 no total). Envoy → `possessio-waf` em mTLS (`-tls-*`, SPIFFE ID verificado, certificado recarregado) no Compose, no Kubernetes e no Envoy de produção; `possessio init` gera o TLS de borda endurecido; 32 casos de certificado no contrato do gate. DPoP, Authorization e XFCC só aparam SP e HTAB em volta do valor (antes, todo controle até 0x20), com 4 casos novos no contrato do validador. Módulo `go/` com mínimo Go 1.27.4. Base da branch: `feat/hardening` com `feat/waf` e `chore/ci-merge-gate`.
- Pontuação de risco no gate (`go/challenge/score.go`, S-0033 proposto, `spec/suite/bot-score.md`): fingerprint TLS escrito pela borda (JA3 no Envoy de referência, JA4 quando houver), listas de endereços do operador e ritmo por sujeito somam pontos; em `enforce`, acima do limiar, o desafio do S-0032 vale para aquele cliente mesmo fora do ataque e com mais bits; `monitor` por padrão; a nota nunca recusa. Pontos e motivos vão ao log do Envoy pelos metadados do `ext_authz`. O SDK web resolve o desafio nativo com WebCrypto, guarda o passe e aceita uma nota opcional do navegador (por exemplo `bot-signal`, escolhida e fixada por quem integra), que o gate só registra. Sem dependência nova. Ameaças ST-273..ST-282.
- Desafio anti-robô no gate (`go/challenge`, S-0032 proposto, `spec/suite/challenge.md`): prova de trabalho SHA-256 nativa, assinada com HMAC e vinculada à chave DPoP, ligada por padrão só na postura `paranoia` (fixa ou lida da camada de runtime do `possessio-l7`; ausente conta como paranoia), resposta `429` com `possessio-challenge`, passe curto devolvido pelo `ext_authz`, aparelhos cadastrados isentos e recusas antes do desafio. Turnstile e reCAPTCHA v3 opcionais substituem o nativo, com segredo só do ambiente, IP só com `sendRemoteIp` e queda do provedor voltando ao nativo. Sem dependência nova (cliente HTTP e parser JSON estrito já existentes). Na integração, o desafio roda também depois das extensões (guard, deceive), com modo e rota no log de decisão; bloco `challenge` inválido recusa com `config.CHALLENGE`; os adaptadores (`go/adapter/core`, `envoy`, `httpapi`) levam ao gate o endereço do par (`sourceAddress` no `/v1/check`) e os cabeçalhos do desafio, devolvem o passe ao cliente (`response_headers_to_add`, e nos cabeçalhos de passagem do `/v1/authz` e do `/v1/auth-request`) e mapeiam o 429 para `RESOURCE_EXHAUSTED`. Ameaças ST-263..ST-272.
- CI e fila de merge local (S-0020, proposto): um ponto de entrada, `tools/ci/ci.sh`, para os hooks do git, a fila e o forge. Lanes por caminho (`tools/ci/lanes.txt`) para Go (`-race`, staticcheck, errcheck, govulncheck), JVM, Android, Rust, contrato (gate e integração JVM), vetores, Lean, web, React Native, Flutter e Swift; sempre `policy` (privacidade com lista de termos fora do repositório, SPDX, Conventional Commits, autor, DCO, regras Go do S-0015 §7, Actions), `secrets` (gitleaks), `sast` (gosec, semgrep opcional, CodeQL no forge) e `deps` (osv-scanner, falha fechada). Achados contra `tools/ci/baseline.json` com prazo de 30 dias; com `FINDINGS_MODE=block` todo achado MEDIUM ou maior bloqueia; a linha de base só guarda os 6 falsos positivos do gitleaks. `merge-check` testa a branch já mesclada numa worktree com a CI da main; `merge` só aceita relatório verde da mesma combinação e grava o relatório em `git notes --ref=ci`; o hook `reference-transaction` recusa commit direto, fast-forward e reset na `main`. `release.yml` com SBOM, cosign keyless e proveniência SLSA; `ci.sh release-local` para o laboratório. Ferramentas novas só de CI, fora dos componentes entregues (versões em `tools/ci/versions.env`). Páginas `docs/ci.md` e `docs/pt-BR/ci.md`; es e zh-Hans pendentes.
- `possessio-waf` (`go/waf`, `go/cmd/possessio-waf`, `deploy/waf`; S-0021 aceito): Coraza 3.8.1 com OWASP CRS 4.25 em Go nativo, chamado pelo Envoy por `ext_proc` antes do `ext_authz` em todas as rotas, inclusive as com contrato do guard. Falha fechada, sem mutação do pedido, cabeçalhos de prova fora do CRS (exclusão na carga), corpo até 64 KiB, log sem valores com o `x-request-id` do Envoy. Começa em `monitor` e o `possessio-waf evaluate` promove a `enforce` depois de 3 dias pela prontidão (falsos positivos só entre requisições que o gate permitiu, cota de 5 % por origem), sem rebaixamento automático. Envoy de referência, laboratório e bench com o filtro; teste ponta a ponta `deploy/waf/smoke.sh` (15 casos) e `deploy/lab/bench/measure-waf.sh`. Medido: +1,0 a 1,3 ms no p50 e +1,0 a 2,4 ms no p99 sobre o gate; a variante wasm (`coraza-proxy-wasm`) foi medida e rejeitada (+2,0 a 2,8 ms no p50, +5,3 a 5,9 ms no p99). Spec `spec/suite/waf.md` (BK-WAF10..WAF37), ameaças ST-136..ST-141.
- Deceive antes do WAF (S-0027 aceito, BK-V18, BK-WAF18): `Diversion.Active` em `go/deceive` responde, só lendo, se a sessão já foi desviada; o Envoy pergunta isso antes do `possessio-waf` e a rota da zona desliga o WAF e o `ext_authz`, então o atacante confirmado nunca vê recusa do WAF. A consulta falha aberta para a cadeia normal. Checagem de deriva em `go/waf/envoy_test.go` com o modelo `go/waf/testdata/envoy-deceive-lookup.yaml`.
- Hardening de implantação por padrão (S-0011, `deploy/hardening/`, status de cada BK-H em `spec/suite/hardening.md` §5): imagens multi-stage em Chainguard por digest, sem shell e como 65532 (gate provado em Docker); `images.lock` com `pin-digests.sh`; `check-digests.sh` e `check-runtime.sh` (bash 3.2, sem rede nem chave, para a lane `hardening` da CI); `sign.sh` (cosign keyless, SBOM CycloneDX e SPDX, provenance SLSA v1 atestada) e `verify.sh` com `trust-policy.txt`; perfil de produção em Compose cujo `start.sh` não sobe imagem por tag nem sem assinatura; Kustomize com PodSecurity restricted, NetworkPolicy default-deny por par da §6, Kyverno verifyImages e require-digest; perfil AppArmor; 32 TracingPolicies do Tetragon `possessio-<componente>-<motivo>` em monitor e enforce; SPIRE, CA de infraestrutura do lab, Redis, PostgreSQL e Envoy em mTLS; External Secrets e Vault Agent; Bottlerocket, Flatcar e lista CIS Nível 2. Testes em `deploy/hardening/test/run.sh` (stubs de cosign, syft, crane e docker), com `POSSESSIO_HARDENING_DOCKER=1` para as provas em Docker. O lab (`deploy/lab`) e `deploy/gate/Dockerfile` passam a usar digests.
- `go/keys` (só biblioteca padrão): chave da asserção do gate atrás de um `Signer` em arquivo (só laboratório), AWS KMS (SigV4 próprio, conferido com o vetor publicado pela AWS) ou Vault Transit, referenciada por `POSSESSIO_GATE_ASSERTION_KEY`; `kid` é o JWK Thumbprint; assinatura remota conferida com a pública; `pkcs11:` recusado (exige cgo). `server.AssertionKey` ganha `Signer` opcional, sem mudar o contrato (BK-H40). Segredos por arquivo (`ReadSecret`, variáveis `*_FILE`; senha em URL recusada em produção, BK-H41).
- Gate no perfil de produção (BK-H50): Redis por `rediss://` com usuário da ACL e certificado de cliente, PostgreSQL só `verify-full` com `sslcert`/`sslkey`, `ext_authz` em mTLS com a borda reconhecida pelo SPIFFE ID verificado, certificados recarregados quando renovados; recusa subir com qualquer salto em texto claro, estado em memória ou chamador por loopback. `possessio-gate healthcheck`. Provado contra Redis 8 e PostgreSQL reais em Docker.
- `possessio doctor` (BK-H11, BK-H12, BK-H31, BK-H33): `container.*` pelo compose e `running.*` por `docker inspect` (`--inspect` ou `--probe`) falham para contêiner da suíte como root, com raiz gravável, capabilities, sem no-new-privileges, seccomp unconfined ou, em produção, por tag; terceiros são aviso. `runtime.tetragon`, `runtime.falco` e `runtime.shirudo` (só detectado/ausente) por `--host-root` ou pelos contêineres.
- Sensor e fence em amd64, 386, arm64 e armv7, autocontidos (S-0026, BK-N15..N18): binário estático sem libc nem runtime, pacotes deb, rpm (inclusive el6), apk e tar gerados por `possessio-pkg` só com a biblioteca padrão, e matriz testada em 47 contêineres limpos (Oracle Linux, Amazon Linux, Ubuntu 12.04 a 24.04, Debian 7 a 12, RHEL, CentOS, Rocky, Alma, Fedora, openSUSE, Alpine, BusyBox).
- Verificação formal do sensor, do fence, do guard e do deceive: 65 teoremas novos (150 no total) em `formal/PossessioFormal/Suite/{Sensor,Fence,Guard,Deceive}.lean`, sobre a queda de B para A sem volta automática e sempre registrada (BK-N54..N58), comandos do fence consumidos uma vez, simulação antes do apply, regra provisória desfeita e só a confirmada de volta no reinício (BK-N112..N123), patches que só restringem e promoção automática que nunca alarga (BK-G31, BK-G33..G35, BK-G62..G66) e desvio só por sinal de alta confiança com modos pela prontidão (BK-V10..V17). Os modelos seguem o código de `7af0212`; o `formal/README` lista o que fica de fora, incluindo três comportamentos em revisão (ST-110, ST-111, ST-114) e o contrato `off` do guard (ST-112).
- `possessio-sensor` (`go/sensor`, S-0016 aceito: modos A e B, B padrão): sensor só leitura para o host legado, em Go só com biblioteca padrão (primeiro código Go do repositório, sem dependência de terceiros; S-0015). FIM com raiz Merkle, leitura de logs com redação, mapa arquivo → rota, envelopes Ed25519 encadeados por mTLS de saída com pin, coletor de referência com indicadores de web shell, atualização assinada com anti-rollback, três camadas de build (`modern`, `legacy-linux` em Go 1.23, `legacy-windows` em Go 1.20).
- Detecção de bypass do gate no sensor (BK-N100..N105): conexões estabelecidas e linhas de log de acesso de origens fora do gate viram `bypass_detected`, sem mudar nada no host.
- `possessio-fence` (`go/sensor/cmd/possessio-fence`, S-0017 aceito, variante B): componente separado, opcional e privilegiado que busca comandos assinados (Ed25519, uma assinatura para `apply` por padrão, duas como opção local) e mantém uma regra de firewall por porta da aplicação que só deixa o gate entrar. Simulação antes do apply, trava sem gate visto, confirmação em 5 minutos, rollback por saúde, desvio reaplicado, `clear` local, auditoria encadeada própria. Backends `iptables` (CentOS 6), `nft` e `netsh`. Fila de comandos no coletor de referência (`-fence-dir`).

### Alterado

- Modelo de ameaças da suíte 0.2.0 (2026-11-28): as ameaças das pontes passam a ST-98..ST-109 (colidiam com ST-91..ST-97 do fence), entram ST-110..ST-114 da revisão das implementações (rollback do fence que perde a regra confirmada, `confirm` atrasado, patch virtual sem efeito com contrato `off`, duas implementações do gate, sessão presa do deceive depois do rebaixamento); 112 ameaças contadas.
- `docs/roadmap.md` (quatro idiomas) refeito para o estado depois do merge: módulos da suíte e SDKs como implementados, com o que falta em cada um; marcos M9..M13.
- Merge geral na `main` (2026-11-28): `feat/gate`, `feat/pki`, `feat/enroll`, `feat/keycloak`, `feat/dbsc`, `feat/passkey`, `feat/updater`, `feat/cli`, `feat/possessio-guard` e `feat/deceive`, com merge commit (histórico das branches preservado). Conflitos só de união em `CHANGELOG.md`, `settings.gradle.kts` (um módulo por linha) e `gradle/libs.versions.toml`. Status dos marcos M0–M8 em `docs/*/roadmap.md` atualizado. Registro: as threads editaram código com `.reversa/reversa-config.json` em `allowLegacyEdits: false` e `allowedPaths: []`, com aval implícito do mantenedor; a configuração do Reversa não foi alterada. Na sequência, quando as threads fecharam, entraram `spike/s-0015` (módulo `possessiosec.com/possessio/go` em `go/`; o sensor fica em módulo próprio, `possessio/sensor`, de propósito, para rodar em hosts legados; o `go/passkey`, que tinha módulo à parte, entrou no módulo `go/` na decisão P-F; os imports do deceive saíram de `dev.possessio/go`), `feat/sensor` (com bypass e `possessio-fence`, S-0017), `feat/sdk-base`, `feat/sdk-web`, `feat/sdk-react-native` e `feat/sdk-flutter` (`Package.swift` com `PossessioPasskey` e `PossessioBridge`).
- `possessio-okhttp`: `resetConnections` tolera sessões TLS do Conscrypt que recusam `invalidate()` e expira o cache; `endSession` da ponte apaga a chave antes de fechar conexões. Módulo React Native e plugin Flutter expõem o `possessio-android-bridge` como `api`, usam `compileSdk` 37 e (Flutter) alvo JVM 17 no Kotlin. Testado em emuladores API 35 e API 28.
- Passkey: opções que não são objeto JSON falham com `passkeyFailed` no Web e no Android, em vez de `SyntaxError` e `unsupported` (BK-B10, BK-B29). Testado no Chromium com autenticador virtual (CDP) e num teste instrumentado no emulador.
- `htu`: porta com zero à esquerda (`:0443`, `:08443`) passa a ser recusada em vez de normalizada, no servidor e nos clientes Swift e Kotlin; vetores `htuInvalid` e 2 casos de contrato (58) (BK-P5).
- `htu` recusa host terminado em ponto nos três lados (BK-P5); token de acesso com byte fora do ASCII é recusado no `ath` (Swift e Kotlin); leitor DER do Kotlin aceita comprimento em 4 bytes como o Swift. Contrato com 57 casos.
- Comentários e nomes de testes citam só regras públicas `BK-*`.
- `JwksKeyResolver`: recarga periódica do JWKS (padrão 5 min), então uma chave retirada pelo IdP deixa de verificar nesse prazo mesmo sem `kid` novo; falha fechada sem busca bem-sucedida há mais de 1 h; `invalidate()` para aviso de rotação; repetição de busca com falha limitada (BK-S7).
- Validador (achados do Reversa): porta do `htu` com valor fora de 1..65535 recusada, coordenadas `jwk` só em base64url canônico (um `jkt` por chave) e escape `\u` só com 4 dígitos hexadecimais; vetores e 5 casos de contrato novos (56).
- Documentação em inglês por padrão, com versão em português (pt-BR): `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `spec/`, `formal/` e `docs/brand/` ganham par `*.pt-BR.md`, e `docs/` ganha `docs/pt-BR/`. Cada página tem seletor de idioma no topo.
- Documentação também em espanhol (`*.es.md`, `docs/es/`) e chinês simplificado (`*.zh-Hans.md`, `docs/zh-Hans/`). O seletor no topo de cada página lista os quatro idiomas; o inglês é a fonte e prevalece (regra 7 do CONTRIBUTING).
- Página `docs/roadmap.md` (nos quatro idiomas): o que está implementado hoje e o que está só especificado (suíte de adoção, marcos M0 a M8, `possessio-passkey`, `possessio-dbsc`), com link no índice e nos READMEs.
- Padrão recomendado: DPoP obrigatório com vínculo ao aparelho no servidor pelo `jkt` registrado; `cnf.x5t#S256` passa a ser camada extra opcional na documentação. Novo `DeviceBinding`/`DeviceRecord` no `possessio-server` (BK-S5).
- Copyright da Under Protection: NOTICE, cabeçalhos SPDX `Apache-2.0` em todo o código, aviso de marca "Possessio", DCO no CONTRIBUTING e metadados de desenvolvedor no POM.
- Projeto renomeado de BoundKey para Possessio (módulo Swift `Possessio`, pacotes `dev.possessio`, artefatos `possessio-*`). Vetores regenerados.

### Adicionado

- `possessio-gate` (M1, em desenvolvimento): ponto único de decisão na frente de API legada (S-0001). Ordem de decisão BK-E21, modos `off`/`monitor`/`enforce` com dono e validade de até 30 dias, anti-downgrade, vínculo com o aparelho, extensões que só restringem, falha fechada com 503 e motivo tipado. Serve `ext_authz` v3 por gRPC (Envoy), `POST /v1/check`, `/v1/authz` (Envoy `http_service`, nginx `auth_request`), `/v1/device-binding` para o IdP (mTLS ou HMAC, BK-I24, BK-I43), `/v1/jwks` e saúde separada. `RedisReplayCache` (`SET NX PX`, BK-E44) e `PostgresDeviceRegistry` pela visão de `deploy/sql/gate-read-side.sql` (só leitura e INSERT de observação, S-0006). `GateMain` com recarga a cada 60 s que mantém a última configuração válida e audita a troca de modo (BK-X6). Interfaces e SPI em `go/gate/README.md`.
- `possessio-context`: `ContextVerifier` do `Possessio-Context` para o backend (BK-X10..X15).
- `possessio-server`: `Mode`, `RouteMode` e `ModeRule` iguais ao modelo formal `Suite/Gate.lean` (M0); `AssertionKeyRing` (publica antes de usar, mantém a anterior, BK-X12) e `ContextAssertionSigner`; `DPoPProofValidator.check` sem registrar o `jti` e `record` depois da decisão; `JwksKeyResolver.available()`.
- Contrato do gate em `spec/contract/gate-cases.json` (49 casos de decisão, 13 de configuração, 21 do verificador), gerado por `tools/contract/generate-gate.ts`.
- `deploy/envoy/envoy.yaml` (referência: `failure_mode_allow: false`, XFCC `SANITIZE_SET`, SDS, saúde separada), `deploy/gate/Dockerfile` (Chainguard, não root) e laboratório perfil A em `deploy/lab/` com `smoke.sh`.
- Dependências novas só no `possessio-gate`: `org.postgresql:postgresql` 42.7.14, `io.grpc:grpc-netty-shaded`, `grpc-protobuf`, `grpc-stub` 1.81.0 e `io.envoyproxy.controlplane:api` 1.0.55. `possessio-core`, `possessio-server`, `possessio-context` e Swift continuam sem dependências de runtime.
- `possessio-pki` (`go/pki`, só biblioteca padrão, sem cgo; decisão registrada aqui conforme o AGENTS.md): `BuildCRL` (o `possessio-crl`: CRL v2 sem IDP, só `cRLNumber` e `authorityKeyIdentifier`, assinada pela intermediária por `crypto.Signer`, janela ≤ 24 h), `InspectCRL`, perfil do aparelho, CSR, `CheckedIssuer`, cliente e configuração do step-ca, sobreposição de intermediárias, inventário e janela de revogação (S-0005, BK-A12..A44). Testado contra um step-ca real; `pki/pkitest` é a PKI de teste.
- Verificado no código-fonte do step-ca (`authority/tls.go`, nov/2026) e contra um step-ca real: a CRL dele sempre traz IDP crítico e não há opção para omiti-lo; com o step-ca, a CRL publicada vem do `possessio-crl` (S-0005 e risco do roadmap atualizados).
- `possessio-enroll` (`go/enroll`, só biblioteca padrão e `pgx`): matrícula de aparelhos e único escritor do cadastro. Desafio de uso único ligado ao `jkt`, CSR no formato BK-M4 atestação plugável, passo a mais e aviso no segundo aparelho, `device_id` opaco, validade de 30 dias ± 10 % limitada pela intermediária, renovação com chave nova e revogação depois da carência, `rebind` de sessão nova, suspensão e revogação, auditoria só de anexar, leitor com cache ≤ 60 s e falha fechada para o gate (BK-A10..A15, BK-A30..A33). Emite pelo `possessio-pki` (`PkiCertificateIssuer` sobre o `CheckedIssuer`, que confere o perfil BK-A17); CSR só com subject vazio ou `CN=<device_id>`. Regras novas BK-A18, BK-A19, BK-A34 e BK-A35 em `spec/suite/enroll.md` (com par pt-BR). Ainda sem verificadores de plataforma, camada HTTP e armazenamento PostgreSQL/Redis.
- Módulo `possessio-keycloak` (`java/keycloak`, marco M3): consulta X.509 `possessio` que só aceita o certificado dentro de uma asserção assinada da borda (`Possessio-Edge-Cert`, BK-I10..I14), executor de client policy `possessio-device-binding` que pergunta ao gate no `/token` (código e refresh) se a chave DPoP é de um aparelho ativo do usuário (`POST /v1/device-binding`, BK-I20..I24, prazo de 500 ms e falha fechada, BK-I50), mapper `possessio-binding-scope` que deixa só o escopo `enroll` para chave desconhecida (BK-I25), listener `possessio-revocation` com webhook assinado e repetição com alarme (BK-I40, BK-I42..I44) e recurso `possessio-events/device-revoked` que encerra as sessões do aparelho revogado (BK-I41, BK-I45). Dependências: Keycloak 26.4.7 só em `compileOnly`, sem transitivas; o JAR de providers leva só o `possessio-server`. 48 testes de unidade e teste ponta a ponta (`java/keycloak/e2e/run.py`, 28 verificações) verdes no Keycloak 26.4.7 e 26.8.2. Spec `idp.md` 0.2.0 com os formatos de fio. O autenticador de passkey (BK-I30..I33) continua só especificado.
- Módulo `possessio-dbsc` (`go/dbsc`): termina o DBSC no servidor com oferta de registro de uso único, verificação do registro com a chave que ele traz, refresh só com a chave **registrada**, cookie curto `__Host-` vinculado, autorização e revogação (BK-D1..D9); roda como módulo do gate.
- `possessio-passkey` 0.1, regras do módulo (`BK-W1..W9`, spec em `spec/passkey-and-dbsc.md` §2.1, que ganha o `BK-W9`, hash da operação): cliente Swift (`PossessioPasskey`: `PKCE`, `AuthorizationRequest` com `dpop_jkt`, `AuthorizationResponse` com `state` e `iss` da RFC 9207, `TokenRequest`), cliente Kotlin (`possessio-passkey`, mesmos tipos, depende só do `possessio-core`) e servidor na integração JVM (`possessio-passkey-server`, sem dependências: `CodeRedemption`, `LoginScope`, `OperationHash`, `StepUpChallenges` com `ChallengeStore` de consumo atômico, `PasskeyRegistration`, `Quarantine` (BK-W14), `AuthenticatorFlags`, `RiskSignals`, `Lifecycle`). A entrega de asserção segue o `deliver` do modelo formal `Suite/Passkey.lean`. Servidor também em Go (`go/passkey`, módulo `possessio/go/passkey`, `go 1.22`, só biblioteca padrão, `go test -race ./...` em `go/passkey`), com a mesma API e os mesmos vetores; `go/passkey` é o servidor do caminho do gate e a versão JVM fica para o autenticador do Keycloak; `encoding/json` só nos testes. Vetores próprios em `spec/vectors/passkey.json`, gerados por `bun tools/vectors/passkey.ts` (determinístico, separado do `generate.ts` para não regerar as assinaturas). A verificação WebAuthn continua com o IdP ou uma biblioteca dedicada. Pendentes: autenticador do Keycloak (BK-I30..I33), `ProofModule` `"step-up"` do gate (BK-W12, BK-W30). A quarentena de passkey nova do modelo formal virou a regra pública `BK-W14` (a citação a um ID privado no `Passkey.lean` foi trocada).
- `possessio-updater` (sem dependências, módulo `java/updater`): núcleo do orquestrador da atualização contínua do S-0012 como máquina de estados por `tick`. Admissão do candidato com índice vencido ou revertido recusado, versão mais velha recusada, assinatura cosign e assinante esperado, SLSA L3, SBOM igual ao lock e CVE crítica (BK-U11, BK-L44); CA, pin, raiz e chaves fora do ciclo automático e chaves só por KMS/HSM (BK-U12, BK-U20); migração só expand/contract contra N e N-1 (BK-U22); contrato, `doctor --probe` e aparelho sintético antes do tráfego (BK-U21); canário 1 → 5 → 25 → 50 → 100 % com tempo mínimo (BK-U30) e portão de métricas verde contra azul só com fonte gate/proxy autenticada (BK-U31, BK-U32); produção automática por padrão e freio opcional que sai depois de N ciclos limpos (BK-U33); congelamento com rollback ou espera (BK-U34); observação de 24 a 72 h, N/N-1/N-2, rollback nunca para versão com CVE crítica e parada com pager quando nenhuma serve (BK-U40..U42); incidente por rollback e versão ruim após falha repetida (BK-U43); auditoria em JSON para o SIEM (BK-U44); configuração com privilégio mínimo e canal só de leitura por https/oci (BK-U50, BK-U51). Execução real (Argo Rollouts, Flagger, Envoy, cosign, scanner) fica atrás das portas em `Ports`.

- Módulo `possessio-guard` (`go/guard` no gate; ferramentas de autoria em `java/guard`), marco M10: contratos positivos na forma intermediária `possessio-guard/1` e importação de OpenAPI, padrões em tempo linear com custo na compilação, recusa de ambiguidade com bytes originais repassados (corpus de 48 casos), patches virtuais que só restringem com CI, rebaixamento e validade, vínculo com manifesto de release assinado, pacote com duas pessoas para alargar, aprendizado como proposta com promoção e rebaixamento automáticos (S-0014 variante C), achados SARIF e pentest e rascunho por IA sem assinatura. Testes GT-01..GT-21 e GT-25. CEL, multipart e YAML pendentes (`BK-G*`).
- `possessio-deceive` (`go/deceive`, só biblioteca padrão): o módulo inteiro (lado do gate, esquema com parser JSON estrito próprio e zona) passa nos 155 casos neutros de `spec/contract/deceive-cases.json`; o gerador é um SplitMix64 com semente, então as respostas falsas saem iguais aos vetores de referência.
- `possessio-deceive` (marco M9, S-0013, `go/deceive`, só biblioteca padrão), desligado por padrão: decisão de desvio no gate (`SignalClassifier`, `RouteModes` com promoção e rebaixamento automáticos pela prontidão, `Readiness` com KS, `Diversion` com sessão presa, recusa rápida, exceções e falso positivo como incidente, `GateReasons`), esquema aprendido só da forma (`SchemaLearner`, `OpenApiSchema`) e zona de deception (`SyntheticData` com semente por sessão, `CanaryMint`, `StagePolicy` com cinco fases, `ZoneText` com `CostBreaker`, `ContentGuard`, `CapacityLimiter`, `DeceiveMetrics`, `DeceiveServer`) (BK-V10..V42). O adaptador `DecisionExtension` entra com o `possessio-gate`; o isolamento de rede fica nos manifestos do M9.
- Camadas para React Native, Flutter e Web em `spec/bindings.md` (nos quatro idiomas): matriz do que cada plataforma garante de verdade (chave em hardware, mTLS, DPoP, atestação, passkey, DBSC), regras `BK-B1..B29`, ameaças ST-98..ST-109 (eram ST-91..ST-102, que colidiam com as do `possessio-fence`; renumeradas em 2026-11-28), vetores `attestBinding` e casos do protocolo da ponte em `spec/contract/bridge-cases.json`. Implementação nas branches `feat/sdk-react-native` (núcleos `possessio-bridge` em Kotlin e `PossessioBridge` em Swift, `possessio-android-bridge` com `androidx.credentials` só nesse módulo, pacote `bindings/react-native`), `feat/sdk-flutter` (`bindings/flutter`) e `feat/sdk-web` (`web/`, sem dependências de runtime).
- Verificação de atestação no servidor (`possessio-server`, pacote `dev.possessio.server.attest`, sem dependências): App Attest (`apple-appattest`) e Android Key Attestation (`android-key`), desafio de uso único por sessão, `clientDataHash` recalculado por BK-B8, CBOR e DER estritos, raízes só da configuração e motivos de recusa fixos. Vetores em `spec/vectors/attestation.json`, gerados por `bun tools/vectors/generate.ts` com raízes de teste (BK-B14..B19, ST-210..ST-216).
- App Attest aceita o `authData` com a flag ED e o mapa de extensões depois da chave COSE, que o iOS atual inclui; sem esse ajuste, todo objeto real era recusado com `malformed`. As extensões não decidem nada (BK-B16).
- `AttestationRoots`: a Apple App Attestation Root CA e as duas raízes atuais de atestação do Google, embutidas e fixadas pelo SHA-256 do DER (BK-B18). Continuam explícitas na `Config`; sem padrão implícito. Sem dependência nova. Pendente: o pin da raiz da Apple ainda não foi confirmado por fonte independente (BK-B18).
- Spec do `possessio-guard` em `spec/suite/guard.md` (com par pt-BR): revisão adversarial do conceito "Adaptive Application Security Gateway", contratos positivos por rota e recusa de ambiguidade (`BK-G10..G24`), patches virtuais que só restringem, com evidência, regressão, rebaixamento automático e validade (`BK-G30..G35`), vínculo com manifesto de release (`BK-G50..G53`), aprendizado só como proposta (`BK-G60..G64`), IA só para rascunho fora do caminho da requisição (`BK-G80..G82`), fluxo e orçamentos (`BK-F10..F22`), testes GT-01..GT-24, itens de pesquisa R1..R6; ADR S-0014 aceito pelo mantenedor em 2026-11-28 com a variante C (contrato aprendido que só aperta sobe sozinho para `enforce` por critério de prontidão BK-G65 e volta sozinho pelo BK-G66; risco residual em ST-63 e ST-65), ameaças ST-63..ST-76 (74 no total), marcos M10 e M11. Só especificação.
- Spec pública dos módulos `possessio-passkey` e `possessio-dbsc` em `spec/passkey-and-dbsc.md` (`BK-W1..W9`, `BK-D1..D9`), em inglês com par pt-BR; só especificação.
- Verificação formal da suíte de adoção: 45 teoremas novos (85 no total) sobre decisor único e modos, `Possessio-Context`, cadastro com escritor único, pacote de política assinado, atualização sem downgrade, passkey e DBSC, além de base64url canônico.
- Rascunho de design da suíte de adoção em `spec/suite/` (ADRs S-0001 a S-0010 aceitos pelo mantenedor; roadmap M0 a M7 em `spec/suite/roadmap.md`; S-0011 de hardening do deploy aceito com as opções A, `BK-H*`, versões e atualizações do wizard com `possessio.lock` (BK-L40..L45), ameaças até ST-50; protocolo neutro de sync do plano de controle `BK-R10..R17` com piso local e regra de duas partes; S-0012 atualização contínua on-premise aceito (produção 100% automática desde o primeiro ciclo por padrão, freio opcional no wizard, risco residual em ST-51 e ST-52); S-0013 `possessio-deceive` aceito (enforce automático por critério de prontidão BK-V16/V17) (deception adaptativa no perímetro, `BK-V10..V42`, ameaças ST-56..ST-62, marco M9), `BK-U10..U51`, ameaças até ST-55, marco M8) (só especificação, nada implementado): arquitetura C4 e fronteiras de confiança, layouts com load balancer (L1 passthrough, L2 L7 com mTLS, L3 multicamada), cenários de API e aplicação web legadas, specs `BK-X`, `BK-E`, `BK-I`, `BK-A`, `BK-L`, `BK-W`, `BK-D`, sequências S1 a S8, ADRs S-0001 a S-0009 (propostos) e ameaças ST-01 a ST-39, wizard do `init` (arquitetura atual, recomendada e diferença), layout L4 com CDN/WAF de terceiros, ADR S-0010 (Envoy como referência), inventário do que se instancia e custódia de chaves (CA de aparelhos separada da CA de infraestrutura). Em inglês com par pt-BR; espanhol e chinês simplificado pendentes.
- Metadados Kotlin publicados na 2.2 (`languageVersion`/`apiVersion`, stdlib mínima 2.2.0) para consumidores com Kotlin/AGP anteriores; guia de colisão de nomes no troubleshooting.
- Classificador explícito de data do certificado do servidor: `CertificateDateClassifier` em Swift e Kotlin, `DateAwareTrustManager` e `Possessio.Builder.serverTrust` no Kotlin; erro de data tem prioridade sobre certificado recusado (BK-C9).
- Testes de que chave retirada do JWKS deixa de valer na busca seguinte (BK-S7).
- Pinning SPKI com conjunto de pins (≥ 2 por host) e erro tipado: `PinSet`/`SPKIPinningEvaluator` (Swift), `PinSet`/`PinningFailureException` (Kotlin) (BK-C8).
- Offset do relógio do servidor exposto e erro tipado de relógio errado: `serverClockOffset`/`deviceClockSuspect` (Swift), `ServerClock.offsetSeconds`/`DeviceClockException` (Kotlin) (BK-C9).
- Política de renovação com backoff, jitter e `Retry-After` em Swift e Kotlin (BK-M5).
- `possessio-server`: nonce com `kid` e chaves anteriores (`NonceKey`), `JwksKeyResolver` e `AccessTokenVerifier`, suíte de contrato (`ContractSuite`, `ContractAdapterMain`, `tools/contract/run.ts`, `spec/contract/`) (BK-S6, BK-S7, BK-S8).
- Marca do projeto em `docs/brand/` (símbolo em rabo de andorinha, cores da Under Protection): SVG, PNG, favicon e guia de uso. Logo no topo do README.
- Vetores compartilhados (RFC 7638, ath, htu, DER, x5t#S256 e proof assinado), gerados por WebCrypto + OpenSSL.
- `Possessio` (Swift 6): `ECPublicJWK`, `DPoP.htu/ath`, `ECDSASignature`, chaves Secure Enclave / software / `SecKey`,
  `DPoPProofFactory`, `ServerClock`, `NonceStore`, `DPoPChallenge`, `KeychainDPoPKeyStore`, `ReinstallGuard`,
  `KeychainIdentityStore`, `CertificateSigningRequest`, `CertificateThumbprint`, `PossessioClient` com DPoP e mTLS independentes.
- `possessio-core` (Kotlin/JVM): equivalentes do núcleo, `IdentityKeyManager` e `Pkcs10`.
- `possessio-okhttp`: `Possessio.Builder`, interceptors de proof e de repetição, `resetConnections`.
- `possessio-android`: `AndroidKeyStoreKeys` (StrongBox → TEE), `KeyLostException`.
- `possessio-server` (integração JVM): `DPoPProofValidator`, `Json` estrito, `Jwk`, `PublicHtu`, `StatelessNonceService`,
  `InMemoryReplayCache`, `Xfcc`, `CertificateBinding`, `TokenBinding`.
- Verificação formal em Lean 4 (`formal/`): 40 teoremas sobre validador, anti-downgrade, frescor, cliente e codificações, sem `sorry` e só com axiomas padrão; modelo conferido contra os vetores.
- CI do GitHub Actions configurada apenas para disparo manual.

[Unreleased]: https://example.invalid/possessio/compare/HEAD
