# Arquivos sensíveis falsos: quem pede um `.git`, `.env`, dump ou backup cai na jaula (`BK-TRAP13..TRAP20`, `BK-TRAP22..TRAP23`)

[English](edge-secret-files.md) · **Português (Brasil)**

> Rascunho 0.1.0 · implementado na branch `feat/atoleiro-arquivos` (sobre `feat/isca-subdominio`). Decisão: [S-0066](adr/S-0066-edge-trap.pt-BR.md). Apoia-se em [edge-trap.pt-BR.md](edge-trap.pt-BR.md) (subdomínio isca, mesma jaula), [deceive.pt-BR.md](deceive.pt-BR.md) (S-0013) e [attack-cost.pt-BR.md](attack-cost.pt-BR.md) (labirinto e atoleiro, S-0036/S-0056).

## 1. Por quê

Um pedido a `/.git/config`, `/.env`, `/backup.zip`, `/dump.sql` ou a uma chave SSH não vem de visitante legítimo: nenhuma página, app ou API aponta esses caminhos. Quem os pede está caçando segredo deixado para trás. Hoje o atoleiro da zona de engano já goteja devagar e tem lotação, mas esses pedidos caíam na aplicação de verdade, e uma varredura solta é bloqueada como ruído, não presa.

Em vez de recusar, a borda manda esses caminhos para a mesma jaula do subdomínio isca, **antes do WAF, do gate e da aplicação**, e a jaula entrega o que o caçador espera achar, só que falso, devagar e marcado:

- um repositório `.git` que as ferramentas de despejo (git-dumper e afins) reconstroem de verdade, com um `.env` que "vazou" num commit antigo e foi apagado depois, para o caçador cavar o histórico;
- `.env`, `wp-config`, credenciais de nuvem (`.aws/credentials`, `.npmrc`, `.git-credentials`, `.pgpass`), `.htpasswd` e chave SSH com aparência real;
- dump `.sql` (e `.sql.gz`) e backup `.zip` ou `.tar.gz` com o dump e o `.env` dentro.

Toda credencial é uma isca rastreável: começa com um token que só a chave de engano da instalação reconhece, atribuído à sessão que o recebeu. Se alguém usar a chave falsa depois, a jaula aponta a sessão.

Além disso, as primeiras linhas do dump falso trazem um `password_hash` PBKDF2 de verdade, de uma senha no formato "palavra de lista comum + sufixo de dígitos da sessão": uma wordlist mais uma máscara de dígitos quebram a senha, mas o texto recuperado é único por atacante. Quem gasta as horas para quebrá-la e volta usando essa senha contra a aplicação de verdade se identifica — o texto recuperado aponta direto a sessão que recebeu o dump. O tempo de quebra (horas, digamos) é só aproximado: depende do hardware e da wordlist do atacante, não é garantia.

**Não é bomba de disco.** Um arquivo feito para encher o disco de quem o extrai, ou um zip recursivo sem fim, causa dano no equipamento de quem descomprime (inclusive pesquisador, buscador ou IP compartilhado), é difícil de desfazer e traz risco jurídico — e derruba e solta o robô, o oposto de prendê-lo. Por isso o corpo comprimido (`.gz`, `.zip`) tem mais ou menos o tamanho do conteúdo, com teto. Uma bomba só de transporte (resposta comprimida com teto rígido, que incha apenas na memória de quem escolhe descomprimir gzip sozinho) foi aprovada pelo dono e fica desligada por padrão.

## 2. Componentes

| Peça | Onde | O que faz |
| --- | --- | --- |
| `go/deceive/zone` (`secrets.go`) | biblioteca | Classifica o caminho, monta o `.git` falso (objetos, index, refs, logs), `.env`, dumps, backups, nuvem, SSH, `.htpasswd`; canary em cada credencial; `UsedCanary` para o uso de volta. |
| `possessio-trap` | `go/cmd/possessio-trap` | Liga os arquivos falsos na jaula (`EnableSecrets`), com o mesmo emissor de canary das táticas. |
| `apps.sh` | `deploy/container/apps.sh` | `POSSESSIO_EDGE_SECRET_FILES` no apps.env: a rota de arquivo sensível em cada host virtual de aplicação e, em `jail`, o cluster da jaula e `POSSESSIO_TRAP=on`. |

## 3. Regras

| ID | Regra |
| --- | --- |
| BK-TRAP13 | Os caminhos sensíveis são uma só expressão (RE2, caminho inteiro sem query): diretórios de controle de versão (`.git`, `.svn`, `.hg`, `.bzr`), `.env` e variantes, `.aws/*` e `.ssh/*`, chaves `id_rsa`/`id_ed25519` e afins, `.htpasswd`, `.git-credentials`, `.npmrc`, `.pgpass`, `.DS_Store`, cópias de configuração PHP (`wp-config.php.bak`, `config.php~`...) e backups/dumps com nome comum (`backup.zip`, `www.tar.gz`, `db.sql`, qualquer `*.sql`/`*.sql.gz` na raiz). `POSSESSIO_EDGE_SECRET_FILES=off` (padrão) \| `jail` (vai à jaula) \| `notfound` (404 da própria borda). |
| BK-TRAP14 | O `.git` falso da sessão é reconstruível por um cliente git real: `HEAD`, `config` (com `remote origin`), `description`, `index` (versão 2), `packed-refs`, `info/refs`, `logs/HEAD`, `refs/heads/main` e objetos soltos (blob, tree, commit) comprimidos com zlib e com o id SHA-1 certo. São quatro commits; o segundo traz um `.env` com as credenciais e o terceiro o apaga (o vazamento clássico, que só aparece no histórico). `git fsck` passa. |
| BK-TRAP15 | `.env`, `wp-config`, nuvem, `.htpasswd`, chave SSH, dump `.sql`(`.gz`) e backup `.zip`/`.tar`(`.gz`) têm aparência de verdade e abrem de verdade (o zip e o tar descompactam), mas nada é real: valores das faixas reservadas (`BK-Z25`), com o "mundo" (projeto, domínio `.internal` falso, pessoas, banco) semeado pela sessão — a mesma sessão vê o mesmo mundo, outra sessão vê outro. Nenhum host, endereço ou segredo real. |
| BK-TRAP16 | A expressão de caminho é a mesma no Go (`SecretPathPattern`) e no `apps.sh` (`SECRET_RE`), conferida por teste byte a byte: um só lugar decide o que é caminho sensível. |
| BK-TRAP17 | Cada arquivo espera um pouco (0,8 a 4 s, com variação por arquivo), goteja devagar (384 bytes/s padrão) e tem teto de corpo (o menor entre o teto de bytes, o que cabe no tempo máximo de gotejamento e o que sobra do orçamento de caracteres da sessão). No máximo 300 arquivos por sessão; além disso, "não encontrado". Os tetos por origem e o total são os da capacidade e da admissão da zona, como no resto do atoleiro. |
| BK-TRAP18 | Toda credencial falsa (senha, chave, token) é um canary da zona, atribuível à sessão que o recebeu. `UsedCanary` procura o canary nos cabeçalhos (`Authorization`, `Cookie`, `X-Api-Key`...) e na query, mesmo após um prefixo do formato (`npm_`, `base64:`), e devolve a sessão. O indicador do pedido diz `secret_file:<tipo>`. |
| BK-TRAP19 | A borda desvia o caminho sensível na frente das rotas de cada aplicação (depois do bloco de recusas baratas L7), com `ext_proc` e `ext_authz` desligados nessa rota: nunca chega ao WAF, ao gate nem à aplicação. Em `jail` vai ao cluster `possessio_trap` (o mesmo da isca), com o endereço reescrito em `possessio-trap-client`; em `notfound` a borda responde 404. Conferido por `envoy --mode validate` e pelo `check-edge-tls`. |
| BK-TRAP20 | Nenhuma bomba recursiva nem feita para lotar o disco de quem puxa o arquivo (dano a terceiro, risco jurídico, derruba em vez de prender). O corpo de arquivo comprimido (`.gz`, `.zip`) tem mais ou menos o tamanho do conteúdo, dentro do teto. |
| BK-TRAP22 | Bomba de compressão só de transporte (aprovada pelo dono): uma resposta `Content-Encoding: gzip` cujo corpo de poucos KiB incha até um teto fixo (padrão 8 MiB, 1 a 64 MiB) **só na memória** de quem descomprime gzip sozinho. Não é recursiva (uma passada de gzip, teto fixo de bytes), não grava nada em disco e some quando o processo do atacante fecha; um cliente com teto de descompressão para no teto dele. Só para sessão já na jaula e só quando o cliente anunciou gzip; **desligada por padrão** (`POSSESSIO_DECEIVE_SQUEEZE_MIB`, 0 = desligado). O corpo comprimido é calculado uma vez e constante (~poucos KiB por resposta, para nós); os tetos por origem e total são os da capacidade da zona. |
| BK-TRAP23 | As primeiras `CrackRows` linhas (padrão 2) do dump falso levam um `password_hash` PBKDF2-SHA256 de verdade, no formato do Django (`pbkdf2_sha256$it$salt$b64`, `CrackIterations` padrão 600000, salt determinístico por linha), de uma senha que é uma palavra de lista comum (`crackWords`) mais um sufixo numérico por sessão (`CrackSuffixDigits` padrão 7, cerca de 3,2·10^8 candidatos com a lista de palavras): quebrável por wordlist mais máscara de dígitos, mas única por atacante. O texto servido fica num registro com teto (texto → sessão, no máximo 200 000 entradas) gravado no diretório de estado da armadilha (`crack-ledger.jsonl`, 0600), recarregado e compactado no início, de modo que a senha quebrada horas depois ainda aponta a sessão depois de um reinício; as entradas vencem depois de `-crack-ttl` (`POSSESSIO_DECEIVE_CRACK_TTL`, padrão 90 dias). `AttributeCracked` (e `UsedCanary`) devolvem a sessão quando a senha quebrada é usada de volta contra a aplicação, depois de um pré-filtro (palavra de lista conhecida + exatamente `CrackSuffixDigits` dígitos) que impede que palpites quaisquer de login sejam atribuídos. Só `CrackRows` linhas levam o hash (o PBKDF2 é caro de propósito) e o hash de cada linha é memoizado; as demais ficam com o enchimento barato. `CrackRows=0` desliga. O tempo de quebra é aproximado, depende do hardware, sem garantia. |

## 4. Fluxo

1. Console ou apps.env: `POSSESSIO_EDGE_SECRET_FILES=jail` (ou `notfound`).
2. Servidor: `apps.sh apply apps.env`. Em `jail`, a borda ganha a rota de arquivo sensível em cada aplicação, o cluster `possessio_trap` entra (mesmo sem subdomínio isca) e `POSSESSIO_TRAP=on` sobe o serviço.
3. Um robô pede `https://app.exemplo.com.br/.git/config`. A borda manda à jaula, que goteja um `.git` falso. O robô roda o git-dumper, reconstrói o repositório, acha o `.env` vazado no histórico, usa a chave. No próximo pedido com essa chave, `UsedCanary` aponta a sessão.

## 5. Ameaças

| ID | Ameaça | Mitigação | Regras | Residual |
| --- | --- | --- | --- | --- |
| ST-980 | Um caminho legítimo é classificado como sensível (falso positivo) e vai à jaula ou vira 404 | Lista só de caminhos que nenhum visitante pede; padrão `off`; a mesma expressão nos dois lados, conferida por teste | BK-TRAP13, BK-TRAP16 | Baixo |
| ST-981 | O `.git` falso é inconsistente e a ferramenta de dump quebra ou percebe a armadilha | Objetos, index, refs e logs válidos; `git fsck` passa; o teste reconstrói com um git real | BK-TRAP14 | Baixo |
| ST-982 | A credencial falsa não é rastreável (não dá para saber quem a pegou) | Cada senha, chave e token é canary HMAC atribuível à sessão | BK-TRAP15, BK-TRAP18 | Baixo |
| ST-983 | O backup ou dump falso não abre (zip/tar inválido) e denuncia a armadilha | `.zip`, `.tar` e `.gz` válidos e abríveis, conferidos por teste | BK-TRAP15 | Baixo |
| ST-984 | Uma enxurrada de pedidos a arquivos sensíveis esgota a jaula ou a CPU | Espera, gotejamento, teto de bytes, de tempo e de arquivos por sessão; capacidade e admissão da zona (por origem e total); disjuntores do cluster | BK-TRAP17 | Médio |
| ST-985 | Um pedido a arquivo sensível chega ao WAF, ao gate ou à aplicação | Desvio na frente das rotas, `ext_proc`/`ext_authz` desligados, vai à jaula ou 404; nunca a um cluster de aplicação; conferido por `envoy --mode validate` e `check-edge-tls` | BK-TRAP19 | Baixo |
| ST-986 | O atacante reconhece os arquivos falsos (dados óbvios, iguais em toda instalação) | Valores das faixas reservadas, mundo semeado pela sessão e pela chave da instalação; `.env` vazado no histórico, plausível. **Aceita:** pega o caçador comum, não o muito cuidadoso | BK-TRAP15 | Médio (aceito) |
| ST-987 | A credencial falsa usada de volta não é detectada (vem com prefixo de formato, em cabeçalho ou query) | `UsedCanary` confere cabeçalhos e query, mesmo após prefixo (`npm_`, `base64:`), e atribui a sessão | BK-TRAP18 | Baixo |
| ST-988 | O arquivo falso vira arma: bomba recursiva ou que lota o disco de quem o puxa | **Decisão:** nenhuma bomba recursiva nem de disco; o corpo de arquivo comprimido tem o tamanho do conteúdo, com teto. Só a bomba de transporte com teto em memória é feita (BK-TRAP22), desligada por padrão | BK-TRAP20, BK-TRAP22 | Baixo |
| ST-994 | A bomba de transporte atinge um cliente legítimo que descomprime | Só para sessão já na jaula (atacante confirmado), só a quem anunciou gzip, desligada por padrão; teto fixo de inflação; um cliente com teto de descompressão para no teto dele | BK-TRAP22 | Baixo |
| ST-995 | A bomba de transporte vira recursiva ou sem fim | Uma passada de gzip, teto fixo de bytes inflados (1 a 64 MiB); corpo comprimido constante, calculado uma vez; nunca grava em disco | BK-TRAP22 | Baixo |
| ST-996 | A bomba de transporte custa CPU ou banda nossa | Corpo comprimido de poucos KiB, calculado uma vez e reenviado; teto por origem e total da capacidade da zona | BK-TRAP22 | Baixo |
| ST-997 | A credencial crackável nunca quebra (forte demais) ou quebra na hora (fraca demais), e perde a função | Palavra de wordlists comuns mais máscara de dígitos; o custo é ajustado por `CrackIterations` e `CrackSuffixDigits` (padrão 7 dígitos, pelo menos 3·10^8 candidatos, conferido por teste); o registro sobrevive a reinício (diretório de estado, validade de 90 dias), e o atacante que volta continua atribuído. **Aceita:** o tempo de quebra é aproximado, depende do hardware e da wordlist, sem garantia | BK-TRAP23 | Médio (aceito) |
| ST-998 | A senha real de um usuário legítimo coincide com o formato da falsa e é atribuída por engano a uma sessão | O registro guarda só textos de fato servidos a uma sessão, e a consulta não devolve nada para um nunca servido; um pré-filtro exige palavra de lista conhecida e exatamente `CrackSuffixDigits` dígitos ao fim antes da consulta | BK-TRAP23 | Baixo |
| ST-999 | O hash PBKDF2 caro é virado contra nós (CPU) com uma enxurrada de pedidos ao dump | Só `CrackRows` linhas (padrão 2) levam o hash e o de cada linha é memoizado por sessão; o gotejamento, os tetos (bytes, tempo, arquivos por sessão) e a admissão da zona limitam os pedidos; `CrackRows=0` desliga | BK-TRAP23 | Baixo |
| ST-989 | Os indicadores dos pedidos a arquivos sensíveis enchem o disco | Compartilham o arquivo de indicadores da jaula, que gira uma vez em 64 MiB | BK-TRAP17 | Baixo |
| ST-990 | O `.git` falso aponta para hosts ou endereços internos reais (url do remote, deploy.sh) | Todos os nomes ficam sob o domínio falso da sessão (`*.internal.<domínio falso>`); nada real | BK-TRAP15 | Baixo |
| ST-991 | A expressão de caminho sensível tem custo alto ou ReDoS | RE2 (sem retrocesso), caminho limitado a 1024 caracteres antes de casar | BK-TRAP13 | Baixo |
| ST-992 | A borda e a jaula discordam do que é caminho sensível (a borda desvia o que a jaula trata como normal, ou o contrário) | A mesma expressão nos dois, conferida por teste byte a byte | BK-TRAP16 | Baixo |
| ST-993 | O arquivo sensível estoura o orçamento de caracteres da sessão e deixa a sessão sem o resto do atoleiro | O corpo respeita o que sobra do orçamento (`left`); o teto de arquivos por sessão limita o total | BK-TRAP17 | Baixo |

## 6. O que não é feito aqui

- A bomba de transporte com `br` (Brotli) além do `gzip`: por ora só `gzip` (biblioteca padrão); `br` exigiria uma biblioteca a mais.
- Tela própria na console para ligar o desvio (por ora é uma linha no apps.env; a chave `POSSESSIO_EDGE_SECRET_FILES` já é aceita pela console).
- Ligar os indicadores de arquivo sensível ao coletor de telemetria (passam pelo arquivo de indicadores da jaula, como o resto da zona).
- Não provado: um git-dumper real num servidor real (o teste usa um cliente git de verdade, mas num repositório montado à mão a partir das respostas).

## 7. Testes

- `go/deceive/zone/secrets_test.go`: classificação (o que é e o que não é sensível), o `.git` reconstruído por um git real com `fsck` e o `.env` vazado no histórico atribuível, `.env`/nuvem/PHP com canary, `.zip`/`.tar.gz`/`.sql.gz` que abrem e cabem no teto, os tetos (bytes, orçamento, arquivos por sessão), o indicador `secret_file:<tipo>`, a mesma expressão do `apps.sh`, e a credencial crackável (o `password_hash` do dump é um PBKDF2 de verdade no formato do Django, recomputável a partir do texto palavra+sufixo; `AttributeCracked`/`UsedCanary` apontam a senha usada de volta à sessão; o pré-filtro recusa palpites quaisquer; `CrackRows=0` desliga).
- `deploy/container/test/installer.test.sh`: o `apps.sh` desvia os caminhos sensíveis à jaula (`jail`) ou a 404 (`notfound`), o cluster da jaula entra uma vez mesmo sem subdomínio isca, a base sem a chave não tem desvio, valor inválido é recusado, e a borda gerada passa no `check-edge-tls`.
