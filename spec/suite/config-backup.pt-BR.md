# Backup (`BK-BKP`)

[English](config-backup.md) · **Português (Brasil)**

Decisão: [S-0072](adr/S-0072-config-backup.pt-BR.md). Código: `go/backup`, `go/cmd/possessio-ops/backup.go`, `go/console/backup.go`, `deploy/container/backup.sh`. Testes: `go/backup/backup_test.go`, `go/backup/data_test.go`, `go/cmd/possessio-ops/backup_test.go`, `go/console/backup_test.go`, `deploy/container/test/backup.test.sh`.

## 1. Para que serve

Perder o servidor significa refazer à mão aplicações, modos, certificados, operadores e passkeys da console, e pedir que cada usuário cadastre o aparelho de novo, com as aplicações protegidas expostas ou fora do ar enquanto isso. O servidor faz sozinho cópias cifradas da configuração, do banco, do Vault local, da trilha de auditoria e dos logs, sem parar nada, e restaura uma delas com um comando.

**Não** é uma imagem da máquina. A memória do Redis fica de fora: guarda sessões de vida curta e marcas contra repetição que qualquer reinício já apaga, e voltar as antigas reviveria sessões encerradas. A saída dos contêineres no journal do sistema e as gravações do suporte remoto também ficam de fora.

## 2. O que entra

| Parte | Pasta | Fica de fora |
|---|---|---|
| `config` | `/etc/possessio` | `backup/` (a metade das chaves que é do servidor), `seccomp/` (vem com a versão) |
| `console` | `<dados>/console` | `audit/` (uma trilha antiga sobre uma nova apagaria evidência), `sessions.json` (uma restauração não pode pôr ninguém dentro) |
| `install` | `/var/lib/possessio-install` | nada |
| `vault` | `<dados>/vault` (armazenamento selado e chave que o abre) | logs e temporários do próprio Vault |
| `db` | um dump de todos os bancos do PostgreSQL e das contas dele: aparelhos cadastrados, revogações e sessões guardadas no servidor | nada |

A trilha de auditoria (`console/audit`, registro de decisões do gate) e os logs (eventos do WAF, eventos dos sensores) crescem sem fim, então vão em arquivos separados, `possessio-audit-*.pbk` e `possessio-logs-*.pbk`, só com o que é novo desde a última execução.

## 3. Regras

| Regra | Texto |
| --- | --- |
| BK-BKP01 | Uma cópia guarda as partes do §2 com dono, modo e SHA-256 de cada arquivo. Arquivo que muda durante a leitura é lido de novo. Limites: 10.000 entradas, 32 MiB por arquivo, 256 MiB para o banco, 384 MiB no total, com o banco incluído; acima do total a execução falha, não corta. |
| BK-BKP02 | Links, dispositivos e sockets não são seguidos nem copiados; eles, arquivos grandes demais e ilegíveis aparecem como deixados de fora na situação e na tela. |
| BK-BKP03 | Toda cópia é cifrada com HPKE (MLKEM768-X25519, HKDF-SHA256, AES-256-GCM) para uma chave pública de recuperação. O servidor só tem a metade pública e não abre as próprias cópias. O cabeçalho em claro traz data, versão da suíte, motivo, contagens e identificador da chave: nenhum nome de host, endereço ou nome de arquivo. |
| BK-BKP04 | Toda cópia é assinada pelo servidor com a chave composta ML-DSA-65 + Ed25519 sobre o arquivo inteiro. A chave de recuperação leva a impressão dessa chave de assinatura, então a conferência não precisa de nada do servidor. Arquivo alterado, cortado, aumentado ou assinado por outra chave é recusado antes de abrir qualquer coisa. |
| BK-BKP05 | Uma execução por hora copia quando a configuração mudou ou quando passaram 24 horas (configurável, de 1 a 168) da última cópia. Entrar na console (contador e último uso da passkey) não conta como mudança. |
| BK-BKP06 | Retenção: as 24 mais novas sempre, a última de cada dia por 30 dias, a última de cada mês por 12 meses. As mais novas ficam seja qual for a data, então um relógio errado nunca esvazia a pasta. |
| BK-BKP07 | Cópias antigas só saem depois de uma execução que terminou bem. A que falha grava o motivo no `status.json` e mantém todas as cópias; a próxima boa limpa o aviso. |
| BK-BKP08 | O `init` deixa a chave de recuperação em `/root/possessio-recovery.key` (0400). O `key-saved` só a apaga quando o operador devolve a mesma chave. Enquanto ela está no servidor, a situação, a tela e o comando avisam. |
| BK-BKP09 | Segunda pasta opcional: recebe toda cópia com a mesma retenção. Pasta no mesmo disco da primeira é recusada, o que também pega um volume que não está montado. |
| BK-BKP10 | A restauração mostra primeiro um plano: o que é criado, trocado, mantido e o que só existe aqui. Arquivos fora da cópia ficam. Os arquivos são gravados ao lado do lugar e renomeados só depois que todos estão no disco. |
| BK-BKP11 | Uma cópia, mesmo com assinatura válida, não grava fora das partes conhecidas: caminho absoluto, `..`, nome repetido, link, parte desconhecida e hash errado são recusados. |
| BK-BKP12 | Cópia de outra versão da suíte é recusada, salvo a pedido (`--other-version`). Em outra máquina, o `host.env` da máquina fica. As senhas do banco, o token do Vault e a chave pública do gate já em uso aqui também ficam. As senhas vêm da cópia quando o banco é restaurado junto (BK-BKP23); o token e a chave pública são emitidos de novo quando a pilha sobe. |
| BK-BKP13 | O `install.sh apply --systemd` cria `/srv/possessio/backup` (0750, root e o grupo da console) e, quando o pacote traz o `possessio-ops`, as chaves e o `possessio-backup.timer`. `backup.sh enable` e `disable` fazem o mesmo à mão; `disable` mantém as cópias. A unidade não tem rede nem privilégio novo, e vê o sistema só para leitura. |
| BK-BKP14 | O timer nunca cria chaves: sem elas ele falha e a console avisa. Uma chave de que ninguém soube produziria cópias que ninguém abre. |
| BK-BKP15 | O `backup.sh settings` muda intervalo, retenção e segunda pasta no `/etc/possessio/backup.env`, executa uma vez com eles e devolve o arquivo anterior se forem recusados. Pelo menos 3 cópias recentes sempre ficam. |
| BK-BKP16 | `backup.sh restore`: plano, pergunta, cópia do estado atual, para a pilha, grava, sobe a pilha. Nada é gravado se a cópia do estado atual falhar ou se a pilha não parar. A pilha para mesmo quando os certificados se perderam. Restaurar a cópia feita logo antes desfaz a restauração. Quando a CA interna muda, o Vault local recebe um certificado novo. |
| BK-BKP17 | O `backup.sh new-key` troca as chaves. As cópias antigas abrem só com a chave antiga, e cada cópia diz qual é a sua. É recusado enquanto a chave anterior ainda está no servidor. |
| BK-BKP18 | O `backup.sh` usa o `possessio-ops` do próprio pacote, coberto pela assinatura do pacote, e recusa um que não tenha backup. A atualização guarda o binário junto da versão nova. |
| BK-BKP19 | A console mostra situação, última cópia, agenda, segunda pasta, o que entra e o que fica de fora, a lista de cópias e os comandos. Ela lê a pasta de cópias só para leitura, não tem chave que as abra e não muda nada no servidor. |
| BK-BKP20 | Toda tela da console mostra um aviso quando não há cópia, a última execução falhou, a execução de hora em hora parou há mais de 3 horas, a segunda pasta não recebe, a chave de recuperação ainda está no servidor ou a situação não pode ser lida. |
| BK-BKP21 | Só um administrador baixa uma cópia, por um nome que o próprio backup dá. A trilha de auditoria registra operador, nome, tamanho e SHA-256 antes de os bytes saírem. |
| BK-BKP22 | O Vault local e o banco vão na mesma cópia da configuração, porque senhas e chaves precisam combinar. O dump é feito dentro do contêiner do banco, pelo socket local, sem senha em linha de comando nem em arquivo. Mudança no banco ou no Vault gera cópia na execução seguinte, de hora em hora. |
| BK-BKP23 | No mesmo servidor a restauração mantém o banco e o Vault em uso e só os traz de volta com `--with-data`, porque dados antigos desfazem cadastros e revogações. Em outro servidor eles voltam, salvo com `--without-data`. Quando o banco é restaurado, as contas, as senhas delas e os arquivos de senha vêm todos da cópia, e o que foi criado depois dela sai. A restauração é uma operação só: tudo é gravado antes ao lado do lugar definitivo, cada banco carrega na própria transação, as senhas mudam por último e os arquivos tomam o lugar no fim. Se um passo falha, os anteriores são desfeitos, e as contas que só a cópia tinha saem. Uma marca (`.restore-half` na pasta de configuração) é gravada antes da carga e sai no sucesso ou no desfazer completo; enquanto ela existe o `start.sh` só sobe o banco, então uma queda ou falta de energia no meio não sobe a pilha com banco e senhas de cópias diferentes. Se o desfazer também falha, o comando avisa e a pilha fica parada; repetir o comando termina a restauração. Banco sem nenhuma linha no mesmo servidor, como depois de perder o volume, não volta sozinho: o plano avisa e mostra o comando exato com `--with-data`, e o Vault em uso fica. Servidor sem identidade de máquina conta como o mesmo servidor. |
| BK-BKP24 | A pasta do Vault é restaurada inteira, e o que só existe aqui sai: armazenamento misturado não abre. Pasta do Vault que sumiu volta mesmo sem `--with-data`. |
| BK-BKP25 | Banco que não responde, ou que não cabe numa cópia, nunca impede a cópia da configuração: a cópia sai sem ele, a parte fica marcada com o motivo, o comando termina com código 3 e a console avisa. A restauração que carrega o banco se recusa a começar se o atual não puder ser copiado antes, mesmo com a parte desligada, ou se não houver espaço em disco para ele. |
| BK-BKP26 | A trilha e os logs vão em segmentos incrementais cifrados e assinados, que acompanham a rotação, de no máximo 64 MiB. Um segmento nunca é regravado. |
| BK-BKP27 | O `backup.sh logs` junta os segmentos numa pasta nova e vazia e informa lacunas, arquivos recusados e arquivos de outra chave. Nunca grava sobre a trilha em uso. |
| BK-BKP28 | Os segmentos ficam por dias, e os logs também por espaço; só logs saem por espaço. Uma execução remove no máximo 48 segmentos de cada tipo, então um relógio errado não esvazia a pasta de uma vez. Nada é gravado quando restariam menos de 512 MiB no disco, e a console avisa. |
| BK-BKP29 | Cada parte tem uma chave de liga e desliga (`DATABASE`, `VAULT`, `AUDIT`, `LOGS`), todas ligadas por padrão. A trilha fica 400 dias (400 a 3650: a cópia nunca guarda menos que a própria trilha), os logs 30 dias (1 a 3650) e 2048 MB (64 a 1048576). Parte desligada aparece como desligada na console. Um comando espera até 2 minutos por uma cópia em andamento. A execução de hora em hora tem limite de 2 GiB de memória. |
| BK-BKP30 | As chaves são criadas durante a instalação, com ou sem systemd, antes de existir qualquer configuração, e o assistente não segue sem elas. Com terminal, o assistente mostra a chave de recuperação, nunca no registro dele, e a apaga do servidor quando o operador a cola de volta. |

## 4. Comandos

| Comando (`sudo deploy/container/backup.sh …`) | O que faz |
|---|---|
| `run` | copia agora |
| `status` | situação, lista e próxima execução |
| `key-saved` | prova que a chave de recuperação está guardada fora e a apaga daqui |
| `settings COPY_DIR=/mnt/backup` | segunda pasta; também `EVERY_HOURS`, `KEEP_RECENT`, `KEEP_DAILY`, `KEEP_MONTHLY`, `DATABASE`, `VAULT`, `AUDIT`, `LOGS`, `AUDIT_DAYS`, `LOGS_DAYS`, `LOGS_MAX_MB` |
| `verify CHAVE CÓPIA` | confere assinatura, chave e conteúdo, não grava nada |
| `logs CHAVE PASTA_NOVA [audit\|logs]` | junta a trilha e os logs copiados numa pasta nova |
| `restore CHAVE CÓPIA [--with-data\|--without-data]` | restaura, com o plano antes |
| `new-key`, `enable`, `disable` | troca de chave e timer |

## 5. Ameaças

| ID | Ameaça | Mitigação | Regras |
| --- | --- | --- | --- |
| ST-1130 | Uma cópia que vaza (segunda pasta, download, disco roubado) entrega certificados, chaves e senhas da suíte | Cifrada para uma chave que não está no servidor; o cabeçalho em claro não dá nomes. No servidor a cópia fica 0640, root e o grupo da console, numa pasta 0750, para a console oferecer o download (BK-BKP21): o grupo lê só o texto cifrado. O espelho na segunda pasta fica 0600 | BK-BKP03 |
| ST-1131 | Quem escreve nas cópias altera uma, ou fabrica outra com a chave pública, para plantar configuração na próxima restauração | Assinatura composta sobre o arquivo inteiro; quem assina está fixado na chave de recuperação. **Residual:** root no servidor assina o que quiser dali em diante; cópias feitas antes e guardadas fora continuam boas | BK-BKP04 |
| ST-1132 | Uma cópia forjada grava fora da configuração durante a restauração | Só caminhos relativos dentro das partes conhecidas; raiz confinada; hashes conferidos antes de qualquer escrita | BK-BKP11 |
| ST-1133 | Uma console tomada planta um link na pasta dela para a execução de root copiar outro arquivo do servidor | Links não são seguidos; a pasta é aberta confinada | BK-BKP02 |
| ST-1134 | A chave de recuperação fica no servidor: um invasor abre todas as cópias, ou o servidor se perde junto e nenhuma abre | Aviso em toda tela até o operador devolver a chave; só então ela é apagada | BK-BKP08, BK-BKP14 |
| ST-1135 | Relógio errado, disco cheio ou falhas repetidas fazem a rotação apagar as cópias boas | As mais novas sempre ficam; rotação só depois de execução boa; limites nos ajustes | BK-BKP06, BK-BKP07, BK-BKP15 |
| ST-1136 | A segunda pasta é um compartilhamento desmontado: as cópias vão para o mesmo disco e se perdem com o servidor | Pasta no mesmo disco é recusada e mostrada | BK-BKP09 |
| ST-1137 | Uma restauração deixa a proteção quebrada ou fora do ar | Plano e pergunta; cópia do estado atual antes; pilha parada antes de gravar; arquivos ligados a dados fora da cópia ficam; desfeita restaurando a cópia feita logo antes; banco, senhas e arquivos mudam juntos ou nada muda, e a pilha não sobe com um par desencontrado. **Residual:** queda de energia nos segundos da troca deixa a restauração pela metade; repetir o comando termina | BK-BKP10, BK-BKP12, BK-BKP16, BK-BKP23 |
| ST-1138 | Depois de uma atualização o timer roda um programa antigo ou ausente e as cópias param sem ninguém notar | O programa vem do pacote em uso; a console avisa depois de 3 horas sem execução | BK-BKP18, BK-BKP20 |
| ST-1139 | Uma conta de operador tomada baixa cópias, ou pede outro arquivo do servidor | Só administrador; nomes no formato do próprio backup, só arquivos regulares; linha da trilha com o hash antes dos bytes; o conteúdo segue cifrado | BK-BKP21 |
| ST-1140 | Restaurar um banco antigo traz de volta um aparelho revogado, ou apaga aparelhos cadastrados depois | No mesmo servidor o banco e o Vault ficam, salvo a pedido, e o plano diz o que será carregado; o estado atual é copiado antes. **Residual:** num servidor novo as revogações feitas depois da cópia se perdem e precisam ser refeitas | BK-BKP23, BK-BKP24 |
| ST-1141 | O banco deixa de ser copiado e ninguém nota, ou a falha dele também para a cópia da configuração | O resto é copiado mesmo assim; a parte mostra o erro, com aviso em toda tela da console | BK-BKP22, BK-BKP25 |
| ST-1142 | Quem tomou o servidor remove ou altera pedaços da trilha copiada, ou uma restauração apaga a evidência em uso | Cada segmento é assinado e numerado; a junção informa lacunas e recusa arquivo alterado; só grava em pasta nova. **Residual:** root no servidor remove segmentos guardados só nele; o que sobrevive é a segunda pasta | BK-BKP26, BK-BKP27 |
| ST-1143 | Uma enxurrada de ataques aumenta os logs até encher o disco e parar as cópias ou o banco | Limite de espaço para logs; espaço livre conferido antes de gravar | BK-BKP28, BK-BKP29 |
| ST-1144 | Relógio muito adiantado faz a retenção apagar a trilha inteira | No máximo 48 segmentos de cada tipo saem por execução | BK-BKP28 |

Não coberto: um invasor com root apaga as cópias do servidor e de uma pasta montada nele. Guarde uma cópia baixada, ou use uma segunda pasta cujo próprio sistema mantém versões, fora do alcance do servidor.
