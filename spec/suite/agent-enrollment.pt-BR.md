# Matrícula de agentes

[English](agent-enrollment.md) · **Português (Brasil)**

Decisão: [S-0042](adr/S-0042-agent-enrollment.pt-BR.md). Código: `go/sensor/internal/enroll`, `possessio-sensor enroll`, `possessio-collector -enroll-dir`, `go/console/agents.go`. Requisitos `BK-AE01..AE11`, ameaças ST-383 a ST-389 e ST-1080 a ST-1083. Também: `go/sensor/install.sh`, `deploy/container/enroll.sh`, `deploy/hardening/compose/compose.enroll.yaml`.

Os pacotes dos servidores legados saem da console depois que a máquina da proteção e a console estão no ar, já atrelados àquela console. O servidor gera as próprias chaves e se matricula com um código de uso único; só vale depois que um admin aprova. Isso substitui o cadastro manual da chave pública do sensor.

## 1. Diretório compartilhado

A console e o coletor compartilham um diretório (mesma conta, 0700, registros 0600, escrita atômica):

| Caminho | Escrito por | Conteúdo |
| --- | --- | --- |
| `codes/<sha256(código)>.json` | console | `{"expires":unix,"fence":bool,"by":operador}`; o código em si nunca é gravado |
| `pending/<id>.json` | coletor | o pedido: id, chave Ed25519 em base64, impressão (16 primeiros bytes do SHA-256, hex), CSR, SO, arquitetura, versão, hora, hash do código |
| `approved/<id>.json`, `refused/<id>.json` | console | `{"by","at","fingerprint"}` |
| `enrolled/<id>.json` | coletor | o pedido com `status: approved`, quem aprovou e, se emitido, o certificado |

## 2. Requisitos

| Requisito | Texto |
| --- | --- |
| BK-AE01 | O código tem 128 bits aleatórios em seis grupos (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXXXX`), vale 30 minutos, só um admin da console cria e fica na trilha da console. Só o SHA-256 dele é gravado. |
| BK-AE02 | `possessio-sensor enroll` gera a chave Ed25519 e a chave de cliente ECDSA P-256 no próprio servidor (elas nunca saem dele) e manda `{code, id, pub, csr, os, arch, version}` por POST para `/v1/enroll`, por TLS com o pin da chave do coletor (BK-N62) e sem certificado de cliente. |
| BK-AE03 | O coletor aceita o pedido só com código existente e dentro do prazo e com id que não esteja matriculado nem pendente; grava em `pending/` e apaga o código (uso único). O mesmo pedido de novo (mesmo id, código e chave) responde pendente; o código para qualquer outro id é recusado. |
| BK-AE04 | Nada é registrado até um admin aprovar na console, conferindo a impressão que o comando mostrou no servidor. O coletor só aplica a aprovação cuja impressão bate com o pedido pendente; então registra a chave no verificador, reescreve o arquivo `-keys` e move o pedido para `enrolled/`. A recusa apaga o pedido. |
| BK-AE05 | Com `-enroll-ca-cert/-enroll-ca-key`, o coletor assina o CSR: CN = id, só autenticação de cliente, validade de 30 dias. A chave da CA fica fora do diretório compartilhado. Sem elas, o sensor usa um certificado da CA de infraestrutura. |
| BK-AE06 | O sensor consulta `GET /v1/enroll?id=&code=` (o código é o segredo da consulta) e só grava o certificado se ele for da própria chave. |
| BK-AE07 | Com `-enroll-dir`, o TLS do coletor passa a verificar o certificado de cliente se houver, em vez de exigir, e uma única conferência que nega por padrão envolve todas as rotas: pedido sem certificado verificado é recusado (401) em qualquer caminho, existente ou não, exceto exatamente `/v1/enroll`. Sem `-enroll-dir`, o TLS continua exigindo o certificado e a mesma conferência fica na frente de todas as rotas. O arquivo da chave da CA não pode ser legível por grupo nem por outros. |
| BK-AE08 | A matrícula nunca mexe nas chaves de operador nem nos quóruns do fence (S-0017): eles continuam com o root de cada servidor. |
| BK-AE09 | Renovação: a CA mínima é raiz própria e o coletor confia nela ao lado da `-client-ca` (uma CA de infraestrutura pode proibir intermediárias). O sensor com `collector.renew` verdadeiro renova o próprio certificado nos últimos 10 dias, tentando no máximo a cada 6 horas, por POST `/v1/enroll/renew` com um CSR, pela conexão mTLS que o certificado atual abre. O coletor emite um novo de 30 dias só para certificado verificado e assinado pela própria CA mínima, mesma chave e mesmo CN, enquanto `enrolled/<id>.json` existir e só nos últimos 15 dias; atualiza o registro. Sem `renew`, certificados da CA de infraestrutura continuam com o operador. |
| BK-AE10 | Um comando: `install.sh --collector URL --pin HEX --code CODE --id ID [--root DIR] [--log FILE] [--start]` confere os quatro valores (todos ou nenhum, padrões estritos) antes de baixar qualquer coisa, instala os pacotes assinados, roda `possessio-sensor enroll` com a conta do sensor, grava o `sensor.json` (com `renew: true`, as raízes web e logs de acesso dados ou encontrados, o arquivo antigo guardado como `.before-enroll`) e liga o sensor depois da aprovação. A console mostra essa linha com `-sensor-install-url` (padrão: o instalador da última versão; https sem caracteres de shell) e, abaixo, o comando de matrícula simples para servidor que já tem o sensor. |
| BK-AE11 | Produção: `deploy/container/enroll.sh setup` (rodado pelo wizard, idempotente) cria a CA mínima (P-256, 5 anos, pathlen 0), põe a chave dela só no segredo do coletor (0400, conta do coletor), cria o diretório dividido e um diretório de chaves que o coletor pode regravar (copiando o `/etc/possessio/sensor-keys.json` antigo) e grava `POSSESSIO_ENROLL=1` e `POSSESSIO_COLLECTOR_URL` no `host.env`. Só então o `start.sh` soma o `compose.enroll.yaml`; ele calcula o pin do coletor do certificado em uso a cada subida e recusa subir sem certificado legível ou sem endereço https do coletor. |

## 3. Ameaças

| ID | Ameaça | Mitigação | Requisitos |
| --- | --- | --- | --- |
| ST-383 | Código vazado matricula um sensor do atacante | Uso único, 30 minutos, aprovação do admin com conferência da impressão, trilha na console e no coletor | BK-AE01, BK-AE03, BK-AE04 |
| ST-384 | Console tomada aprova um sensor do atacante | A aprovação só registra uma fonte de dados; não dá comando sobre servidores; toda aprovação fica nas duas trilhas | BK-AE04, BK-AE08 |
| ST-385 | Alguém troca o pedido pendente por outra chave antes da aprovação | A aprovação leva a impressão que o admin viu; o coletor só aplica à mesma impressão | BK-AE04 |
| ST-386 | A chave da CA mínima vaza | Fora do diretório dividido, só no segredo do coletor (0400); certificados curtos; raiz própria, aceita só pelo coletor; a CA de infraestrutura (step-ca) continua possível | BK-AE05, BK-AE11 |
| ST-387 | O endpoint de matrícula sem autenticação é usado para encher o diretório | Tamanhos estritos, regra de id, código válido exigido antes de gravar, no máximo 1000 registros listados | BK-AE03 |
| ST-388 | O TLS "verifica se houver" deixa um sensor sem certificado mandar envelopes | Conferência por caminho: envelopes e ordens do fence exigem certificado verificado | BK-AE07 |
| ST-389 | Um intermediário responde ao comando de matrícula | Pin da chave do coletor; certificado de outra chave é recusado | BK-AE02, BK-AE06 |
| ST-1080 | Um certificado de cliente roubado é mantido vivo para sempre pela renovação | Renovação só nos últimos 15 dias, para a mesma chave (que nunca sai do servidor), enquanto o id estiver matriculado; apagar o registro de matrícula encerra; cada renovação fica na trilha do coletor | BK-AE09 |
| ST-1081 | Um certificado de outra CA vira certificado da CA mínima pela renovação | O coletor só renova certificado assinado pela própria CA mínima, conferido contra ela | BK-AE09 |
| ST-1082 | A linha única é alterada ou seus valores carregam código de shell | O instalador confere a lista de pacotes assinada com a chave fixada; cada valor passa por padrão estrito antes de qualquer coisa rodar; a console recusa endereço de instalador com caracteres de shell; o código vale uma vez | BK-AE10 |
| ST-1083 | A console mostra endereço ou pin velhos do coletor e servidores se matriculam no coletor errado | O pin é calculado do certificado em uso a cada subida; a subida recusa sem ele ou sem o endereço; pin errado falha fechado no servidor | BK-AE11 |

Pendências: o coletor pedir a emissão à CA de infraestrutura do projeto (possessio-pki, step-ca) em vez da CA mínima; uma ação da console que remova um servidor matriculado (hoje: apagar o registro de matrícula e a chave dele).
