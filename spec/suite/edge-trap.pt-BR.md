# Subdomínio isca: um nome que só atacante alcança, mandado direto para a zona de engano (`BK-TRAP01..TRAP12`, `BK-TRAP21`)

[English](edge-trap.md) · **Português (Brasil)**

> Rascunho 0.1.0 · implementado na branch `feat/isca-subdominio`. Decisão: [S-0066](adr/S-0066-edge-trap.pt-BR.md) (proposta). Apoia-se em [edge-ban.pt-BR.md](edge-ban.pt-BR.md) (S-0052), [cloudflare.pt-BR.md](cloudflare.pt-BR.md), [deceive.pt-BR.md](deceive.pt-BR.md) (S-0013), [attack-cost.pt-BR.md](attack-cost.pt-BR.md) (labirinto, S-0036/S-0056) e [console.pt-BR.md](console.pt-BR.md) (S-0041).

## 1. Por quê

Nenhum visitante legítimo tem motivo para chegar a um nome de DNS que nenhuma página, app ou documento aponta. Quem chega ali achou o nome nos registros públicos de certificados, numa força bruta de DNS ou numa lista de palavras: robô de varredura ou atacante. Isso faz do nome isca um detector quase sem falso positivo, e barato.

Com a Cloudflare na frente, a mesma integração que bloqueia na Cloudflare (S-0052) pode criar o nome, e a borda já decide o endereço do cliente e escreve a linha que o fail2ban lê. Então um pedido à isca pode:

- ir direto para a zona de engano (labirinto, base falsa, táticas), nunca para a aplicação protegida, o WAF ou o gate;
- colocar o endereço sob um **desafio** curto da Cloudflare nos nomes protegidos (ou em todos os nomes da zona com `POSSESSIO_BAN_CF_SCOPE=zone`, [edge-ban.pt-BR.md](edge-ban.pt-BR.md) BK-BAN33), para que o mesmo robô fique mais lento quando tentar os nomes reais.

Desafio, não bloqueio: endereço de operadora (CGNAT), VPN ou empresa leva gente inocente junto, e uma pessoa passa no desafio gerenciado.

## 2. Componentes

| Peça | Onde | O que faz |
| --- | --- | --- |
| `go/ban` (`trap.go`) | biblioteca | Regras do cloudflare-trap.env e do nome isca, o cliente de DNS (nome da zona, registros de um nome, criar, trocar, apagar) e a jail da isca no ban.env. |
| `possessio-cfban trap` | `go/cmd/possessio-cfban` (imagem da console) | `check`, `apply`, `status`, `off`, com `-apps` para conferir que a borda serve o mesmo nome. |
| `cloudflare.sh trap` | `deploy/container/cloudflare.sh` | No servidor: `token trap`, `trap apply`, `trap status`, `trap off`. |
| `apps.sh` | `deploy/container/apps.sh` | `POSSESSIO_EDGE_TRAP_HOST` e `POSSESSIO_EDGE_TRAP_MODE` no apps.env: o host virtual da isca, o destino da jaula e a linha de log da isca; `POSSESSIO_TRAP` no host.env. |
| `possessio-trap` | `go/cmd/possessio-trap`, alvo de imagem `trap` | A zona de engano da isca: sessão a partir do endereço do cliente, chave da instalação, indicadores. |
| `compose.trap.yaml` | `deploy/hardening/compose` | Serviço opcional e a rede `trap`, somados pelo `start.sh` só com `POSSESSIO_TRAP=on`. |
| console | tela Bloqueio de atacantes | Prepara ban.env, apps.env e cloudflare-trap.env; toda tela mantém as linhas da isca no apps.env. |

## 3. Regras

| ID | Regra |
| --- | --- |
| BK-TRAP01 | O cloudflare-trap.env só tem `POSSESSIO_TRAP_ZONE`, `POSSESSIO_TRAP_HOST` e `POSSESSIO_TRAP_TARGET`, cada uma uma vez, valores em `[A-Za-z0-9._/:,-]`; nada é executado. A zona tem 32 caracteres hexadecimais minúsculos. |
| BK-TRAP02 | O nome isca é um nome de DNS em minúsculas com pelo menos três partes, sem curinga, até 253 caracteres, e a primeira parte não tem nenhuma palavra que entregue a isca (trap, honey, decoy, canary, isca, armadilha, possessio, deceive, engano, jail, jaula, tarpit, bait, fake). Não é o nome público de nenhuma aplicação protegida. A mesma regra está no `go/ban`, no `apps.sh` e na console. |
| BK-TRAP03 | A integração é dona de exatamente um registro de DNS, reconhecido pelo comentário `possessio:trap`. Um registro de qualquer tipo sob o nome isca sem esse comentário para o `apply` e nunca é mexido; o `off` apaga só registros com o comentário; dois registros com o comentário sob o nome param o `apply`. O nome precisa estar sob a zona do token (conferido com o nome de zona que a Cloudflare devolve). |
| BK-TRAP04 | O registro é do tipo A, com proxy, TTL automático, apontando para o IPv4 público da borda (nunca privado, loopback, CGNAT ou reservado). O `apply` pode rodar de novo sem mudar nada e devolve o que alguém mudou no painel (proxy desligado, outro endereço, outro tipo); o `status` diz `missing`, `ready` ou `wrong: …` e sai com 0 só quando está pronto. |
| BK-TRAP05 | Ordem: a borda primeiro, o registro depois. `cloudflare.sh trap apply` recusa enquanto `POSSESSIO_EDGE_TRAP_HOST` do apps.env não for o mesmo nome. O token de DNS tem arquivo próprio, `/etc/possessio/secrets/cloudflare-trap.token` (root, 0600), token personalizado com Zone · DNS · Edit só nesta zona, gravado por `cloudflare.sh token trap` sem eco; nunca é o token do bloqueio e nunca aparece em linha de comando, URL, arquivo que a integração escreve ou na console. Troca de nome apaga antes o nosso registro do nome antigo. |
| BK-TRAP06 | A borda escreve uma linha `possessio-edge trap ip=… peer=… code=… rid=…` no log de recusas para cada pedido do host virtual da isca (CEL `xds.virtual_host_name == 'possessio_trap'`; `"false"` quando não há isca). A jail `possessio-trap` lê essa linha com `maxretry = 1`, `findtime = 600`, o mesmo `ignoreip` das outras jails e só a ação da Cloudflare. Ela não pode ser listada como jail existente. |
| BK-TRAP07 | Um bloqueio da isca é sempre `managed_challenge`, seja qual for o `POSSESSIO_BAN_CF_MODE`, por `POSSESSIO_BAN_TRAP_BANTIME` segundos (900 por padrão, de 60 a 86 400). Não há bloqueio local para a isca. `POSSESSIO_BAN_TRAP=on` exige a Cloudflare ligada e é recusado quando a zona serve API de app móvel (`POSSESSIO_BAN_APP_API=on`: app nativo não resolve desafio); aí a isca só alimenta a zona de engano. |
| BK-TRAP08 | O host virtual da isca atende só o nome exato (e `:8443`), desliga ext_proc e ext_authz, mantém as recusas baratas do L7 (405, 413) e manda o resto para o cluster `possessio_trap` (modo `jail`, tempo de rota 120 s, disjuntores) ou responde uma página 404 simples da própria borda (modo `static`, para servidor sem folga para a zona de engano). Nunca vai para um cluster de aplicação e nunca aparece nas rotas do gate. |
| BK-TRAP09 | A borda escreve o endereço que decidiu em `possessio-trap-client` com `OVERWRITE_IF_EXISTS_OR_ADD`. O `possessio-trap` descarta esse cabeçalho e todo `possessio-deceive-*` que o cliente mandou, responde 404 sem endereço válido e entrega à zona um id de sessão e um id de origem que são HMAC-SHA-256 do endereço com a chave da instalação: a zona nunca vê o endereço, o cliente não escolhe a sessão e o mesmo cliente fica no mesmo labirinto. |
| BK-TRAP10 | O `possessio-trap` só roda pelo `compose.trap.yaml`, que o `start.sh` soma só com `POSSESSIO_TRAP=on` (gravado pelo `apps.sh apply` quando a isca está em modo `jail`). Fica na rede interna `trap` com a borda e mais nada (nunca edge, core, kms, ops ou console), só leitura, sem nenhuma capacidade, usuário 65532, limites de 1 CPU, 512 MiB e 64 processos. O único lugar gravável é o diretório de estado (0700, 65532): a chave da instalação (32 bytes aleatórios, 0600, criada uma vez com `O_EXCL`, recusada se estiver aberta a outros ou com outro tamanho) e o arquivo de indicadores, que gira uma vez em 64 MiB. Só escuta. |
| BK-TRAP11 | A tela Bloqueio de atacantes da console prepara o ban.env com a jail da isca, o apps.env com as linhas da isca (as aplicações ficam) e o cloudflare-trap.env com os comandos. Um pedido sem `trap_host` mantém a isca do apps.env atual; as telas de aplicações, proteção na frente e assistente também mantêm. Recusa: nome que entrega a isca, nome de aplicação, destino privado ou IPv6, modo desconhecido. Avisos: jail da isca sem nome, isca sem a Cloudflare na frente. |
| BK-TRAP12 | O registro da isca é a única mudança de DNS da integração com a Cloudflare (exceção ao §1 do cloudflare.pt-BR.md). O token de DNS só é preciso para `apply`, `status` e `off`: o registro continua quando o token é revogado, e revogar depois do `apply` é a prática recomendada. |
| BK-TRAP21 | O nome da isca é sugerido depois de reconhecer o nicho e o idioma das aplicações protegidas: `cloudflare.sh trap suggest` lê o apps.env, pede a cada aplicação (a partir do servidor, com o Host que ela espera, sem seguir redirecionamento nem link para outro host) a primeira página e até 4 links dela mesma e, se houver, o OpenAPI; nicho e idioma saem do mesmo detector que a zona de engano usa para a base falsa, e o atributo `lang` das páginas vence quando a maioria concorda. Os nomes vêm de uma lista por nicho e idioma (pt, es, en) misturada com palavras da própria aplicação e um sufixo de "esquecido" (`pedidos-antigo`), numa ordem própria por domínio; todo nome passa pelas regras de nome (sem palavra que entrega a isca), nunca é host de aplicação e, com o token de DNS, nunca é um nome que a zona já tem (falha na consulta interrompe a sugestão). A console mostra uma prévia só pelos nomes das aplicações, porque nunca fala com elas. Nada é gravado. |

## 4. Fluxo

1. Console, Bloqueio de atacantes: ligue a isca, digite o nome (por exemplo `admin`, `staging`, `api-old` sob a zona), o IPv4 público da borda e o tempo do desafio. Ela prepara três arquivos.
2. Servidor: `apps.sh apply apps.env` (a borda ganha o host virtual da isca e, em modo `jail`, o serviço `possessio-trap` sobe); `ban.sh apply ban.env` (jail `possessio-trap`).
3. Servidor: `cloudflare.sh token trap` (token de DNS), depois `cloudflare.sh trap apply cloudflare-trap.env`. O registro sobe com proxy ligado.
4. Um robô lê o certificado nos registros públicos ou adivinha o nome e pede `https://admin.exemplo.com.br/.env`. A Cloudflare repassa para a borda; a borda manda para a zona de engano e escreve a linha da isca; o fail2ban cria na Cloudflare uma regra `managed_challenge` por 15 minutos; o próximo pedido do robô a `www.exemplo.com.br` recebe um desafio.

## 5. Ameaças

| ID | Ameaça | Mitigação | Regras | Residual |
| --- | --- | --- | --- | --- |
| ST-960 | Um visitante legítimo chega na isca (erro de digitação, um scanner de segurança contratado pelo cliente, um buscador) e recebe desafio nos nomes reais | Nome sem link em lugar nenhum; desafio, nunca bloqueio; 15 minutos por padrão; teto de um dia | BK-TRAP06, BK-TRAP07 | Baixo |
| ST-961 | Um endereço compartilhado (CGNAT de operadora, VPN, empresa) toca a isca e gente inocente atrás dele recebe desafio | Só desafio, curto; sem bloqueio local; recusado quando a zona serve API de app nativo | BK-TRAP07 | Médio |
| ST-962 | O atacante reconhece a isca (nome, página, padrão nos registros de certificados) e desvia dela | **Aceita:** a isca pega a maioria barulhenta, não para um atacante cuidadoso; nomes que entregam a isca são recusados; a base falsa tem o sabor da instalação | BK-TRAP02, BK-TRAP10 | Médio (aceito) |
| ST-963 | Um X-Forwarded-For forjado na isca faz o fail2ban desafiar um terceiro | A linha da isca leva o endereço que o Envoy decidiu (X-Forwarded-For só das faixas da Cloudflare no modo `cloudflare`); Cloudflare e faixas privadas nunca são bloqueadas; a console avisa quando a borda não está com a Cloudflare | BK-TRAP06, BK-BAN14 | Baixo |
| ST-964 | Uma enxurrada na isca esgota a jaula, a borda ou a lista de regras da zona | Lotação e admissão da zona, disjuntores no cluster, limites L7 da borda, tempo curto; número de regras limitado pelos bloqueios ativos; reconciliação a cada 15 minutos | BK-TRAP08, BK-TRAP10 | Médio |
| ST-965 | Um pedido à isca chega na aplicação protegida ou no gate (truque de Host, caixa, porta, rota errada) | Domínios exatos; o host virtual da isca só vai para `possessio_trap` ou um 404 direto; conferido com `envoy --mode validate` e num Envoy real | BK-TRAP08 | Baixo |
| ST-966 | Uma exploração na jaula alcança dados, chaves ou a aplicação | Rede interna só com a borda, só leitura, sem capacidades, sem saída, sem segredo além da própria chave | BK-TRAP10 | Baixo |
| ST-967 | Um cliente escolhe a sessão ou manda cabeçalhos de engano para guiar a zona ou cair no labirinto de outro | A borda reescreve o cabeçalho do cliente; o serviço descarta os cabeçalhos do cliente e tira sessão e origem por HMAC com a chave da instalação | BK-TRAP09 | Baixo |
| ST-968 | O token de DNS é roubado e usado para mudar os nomes reais da zona | Token próprio, Zone · DNS · Edit numa zona, root 0600, nunca o do bloqueio; revogar depois do apply (o registro fica). **Residual:** a Cloudflare não limita um token a um registro; enquanto ele existe, edita todos os registros da zona | BK-TRAP05, BK-TRAP12 | Médio |
| ST-969 | A integração sobrescreve ou apaga um registro de DNS real | Dono pelo comentário; registro de outro para o apply; off apaga só o nosso | BK-TRAP03 | Baixo |
| ST-970 | O registro fica sem proxy e publica o endereço da borda | O apply sempre liga o proxy e o devolve; o status mostra `wrong: proxy is off` | BK-TRAP04 | Baixo |
| ST-971 | Uma console tomada prepara uma isca que aponta para o servidor do atacante (um nome convincente sob o domínio real) ou reusa o nome de uma aplicação | A console só prepara; o admin vê a diferença e confirma no servidor; nomes de aplicação, destinos privados e nomes que entregam a isca são recusados. **Residual:** o admin precisa ler o endereço de destino | BK-TRAP11, BK-TRAP05 | Médio |
| ST-972 | Indicadores escritos a cada pedido do atacante enchem o disco | Um arquivo no diretório de estado, que gira uma vez em 64 MiB | BK-TRAP10 | Baixo |
| ST-973 | As respostas da isca entregam a defesa (mesma página em toda parte, cabeçalho que diz o nome) | O modo static responde uma página genérica de não encontrado; labirinto e base falsa da jaula saem da chave da instalação; nenhum cabeçalho diz o nome do produto | BK-TRAP08, BK-TRAP10 | Médio |
| ST-974 | Um nome de isca que não combina com a aplicação (seguradora com nome de loja, nomes em inglês num site em português) é reconhecido como isca | Os nomes sugeridos seguem o nicho e o idioma reconhecidos nas páginas, rotas e OpenAPI; quem escolhe continua sendo o admin | BK-TRAP21 | Baixo |
| ST-975 | Toda instalação do mesmo nicho recebe o mesmo nome de isca, e um robô aprende uma vez só | Ordem própria por domínio e palavras da própria aplicação na lista | BK-TRAP21 | Baixo |
| ST-976 | A sugestão oferece um nome real (host de aplicação, registro que a zona já tem) e a isca o toma | Hosts de aplicação nunca são oferecidos; com o token cada nome é conferido na zona e falha na consulta interrompe; o `apply` continua recusando registro que não criou | BK-TRAP21, BK-TRAP03 | Baixo |
| ST-977 | Ler as páginas transforma a sugestão num robô da rede interna ou vaza palavras da aplicação | Só os endereços do apps.env, no máximo 5 pedidos por aplicação, sem seguir redirecionamento, links só do mesmo host, 1 MiB por página, scripts não são lidos; palavras vistas uma vez ou só com maiúscula (nomes de pessoas e marcas) ficam de fora; nada é gravado nem enviado | BK-TRAP21 | Baixo |

## 6. O que não é feito aqui

- Regras do WAF da Cloudflare para a isca (uma regra que desafia já na Cloudflare, sem ir até a origem) ficam para a etapa 4 do cloudflare.pt-BR.md.
- Os eventos da isca na história do aparelho e na telemetria passam pelo arquivo de indicadores; ligar ao coletor fica com a telemetria da própria zona de engano.
- Perfis AppArmor e Tetragon próprios do `possessio-trap` (ele roda sob `possessio-default`).
- Não provado: a API de DNS real da Cloudflare (os testes usam uma API em memória) e o fail2ban 1.0.2 lendo a linha da isca num servidor real.

## 7. Testes

- `go/ban/trap_test.go`: cloudflare-trap.env, regras do nome, apply/status/off contra uma API de DNS em memória (dono, mudança no painel, registro de outro, conferência da zona), a jail da isca e o modo dela.
- `go/cmd/possessio-cfban/trap_test.go`: o comando, a conferência da borda com `-apps`, nenhum token em URL.
- `go/ban/trapname_test.go` e `go/cmd/possessio-cfban/trapsuggest_test.go`: nicho e idioma reconhecidos (loja em português lida pelas páginas, seguradora em inglês, clínica pelo `lang`), listas sem palavra que entrega a isca, ordem por domínio, hosts de aplicação e nomes da zona descartados, só links do mesmo host.
- `go/cmd/possessio-trap/main_test.go`: a zona responde com o labirinto, sessão a partir do endereço, cabeçalhos forjados ignorados, chave da instalação, giro dos indicadores.
- `go/console/ban_test.go` (`TestBanTrap`): os arquivos preparados, a isca mantida pelas outras telas, recusas.
- `deploy/container/test/installer.test.sh`: o apps.sh gera o host virtual da isca e recusa nomes ruins; o cloudflare.sh tem `trap`.
- À mão nesta branch: a borda gerada passou no `envoy --mode validate` (Envoy 1.36.13, a versão fixada) e, rodando, mandou a isca para o `possessio-trap`, reescreveu um `possessio-trap-client` forjado, escreveu uma linha da isca por pedido e, no modo `static`, respondeu a página 404.
