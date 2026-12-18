# Modo de aprendizado do sensor de servidor legado: AppArmor em complain, auditd e um perfil positivo que o administrador aplica (`BK-AP01..AP40`)

[English](sensor-learn.md) · **Português (Brasil)**

> Rascunho 0.1.0 · decisão [S-0051](adr/S-0051-sensor-learn-mode.pt-BR.md) (**aceita**). Implementa os níveis L2 (audit) e L3 (AppArmor em modo de aprendizado) de [sensor-profile.pt-BR.md](sensor-profile.pt-BR.md) (S-0031) no `possessio-tracer`, opcional e privilegiado, e muda como o enforce chega ao servidor: a console confere a prontidão e gera o arquivo e o comando, e **nunca escreve no servidor**. Onde as duas línguas divergirem, vale o inglês.

## 1. Por quê

Uma aplicação web legada costuma rodar com muito mais do que precisa. O runtime de uma aplicação Jetty ou Struts no Ubuntu 16.04 pode iniciar qualquer programa, escrever onde a conta dele alcança e se conectar a qualquer lugar. Quando uma requisição explora a aplicação, a primeira coisa que o atacante faz é abrir um shell.

Este modo deixa o administrador colocar **uma aplicação** sob um perfil que descreve o que ela de fato faz, sem escrever o perfil à mão e sem parar a aplicação para aprender:

1. o tracer carrega um perfil AppArmor em modo **complain** para o executável da aplicação e acrescenta regras do **auditd** para a conta dela: programas iniciados, conexões de saída, escritas;
2. o tracer relata o que vê, agregado, ao coletor; a console guarda e monta um **perfil positivo** (tudo o que não está listado é negado);
3. a janela de aprendizado precisa cobrir as **rotinas raras** (fechamento do mês, backups, renovação de certificado). Até lá a console mostra o que falta;
4. quando o perfil fica pronto, a console mostra o perfil com o hash e entrega ao administrador **um arquivo e um comando**. O administrador aplica no servidor, em enforce, como root. A console nunca escreve no servidor.

Um shell aberto pelo runtime da aplicação é **alerta forte já durante o aprendizado**: é o sinal mais comum de web shell ou de execução remota de código, e nunca é aprendido em silêncio.

## 2. Componentes

| Componente | Onde | Privilégio | O que faz aqui |
|---|---|---|---|
| `possessio-tracer` | servidor legado, Linux | root para `learn-start`, `learn-stop`, `enforce`, `rollback` (rodados por um administrador no terminal); o serviço `run` fica só com `CAP_DAC_READ_SEARCH` e `CAP_SYS_PTRACE` | carrega e remove o perfil complain e as regras de audit, lê o log de audit e o `kern.log`, agrega, levanta alertas fortes, assina e envia envelopes, aplica o perfil de enforce que o administrador traz |
| `possessio-collector` | host suportado | nenhum | confere os envelopes do tracer e grava linhas `learn_*` com limites e alarmes |
| `possessio-console` | host suportado | nenhum | guarda o que os tracers relataram, confere a prontidão, pede a uma pessoa que decida os itens marcados, monta o perfil, entrega o arquivo e o comando |
| administrador | terminal do servidor | root | roda o comando com o arquivo baixado da console |

O tracer é um binário **separado e opcional**, no molde do fence (S-0017) e do healer (S-0037). O sensor continua sem privilégio (S-0016). O tracer tem chave Ed25519 própria e cadeia própria de envelopes assinados e numerados, spool próprio e o mesmo transporte mTLS até o coletor, com a chave do coletor fixada, como o `possessio-heal` (BK-AP08). Não escuta porta e não recebe ordem pela rede.

## 3. Início do aprendizado (`BK-AP01..AP06`)

- **BK-AP01.** O aprendizado é opcional, por sujeito, e exige root. Um sujeito é declarado na configuração do tracer: um nome curto (`^[a-z0-9][a-z0-9_-]{0,31}$`), o caminho absoluto do executável, a conta **sem privilégio** com que roda (uid 0 recusado), os diretórios onde se espera que escreva e o anexo (`path` ou `unit`).
- **BK-AP02.** Nunca enfraquecer um confinamento em vigor para aprender. Se algum processo do sujeito já roda sob outro perfil AppArmor ou outro rótulo SELinux (`other_profile`), ou os processos estão divididos entre rótulos (`mixed`), o `learn-start` recusa e diz qual rótulo.
- **BK-AP03.** **Anexo.** Por `path`, o perfil se prende a todo processo que roda aquele executável. Isso está errado quando o executável é compartilhado: num servidor com vários serviços JVM, todos rodam `/usr/lib/jvm/.../bin/java`. Se processos do mesmo executável rodam sob outras contas, o `learn-start` recusa, a menos que o sujeito seja anexado por `unit` (o perfil não tem caminho; o administrador acrescenta `AppArmorProfile=possessio.<nome>` à unidade systemd num drop-in, impresso pelo tracer) ou que `allow_shared_exe` esteja ligado de propósito. O perfil de enforce mantém o mesmo anexo do perfil de aprendizado (BK-AP32).
- **BK-AP04.** **Regras de audit** são escritas por arquitetura num arquivo próprio e carregadas com `auditctl -R`. Filtram pelo uid do sujeito e levam três chaves: `possessio_learn_exec` (`execve`, `execveat`), `possessio_learn_net` (`connect`; no i386, `socketcall` com `a0=3`) e `possessio_learn_write` (`open` com `a1&3`, `openat` com `a2&3`, `creat`, `rename`, `unlink`, `mkdir`, `link`, `symlink`, `truncate`, `chmod` e as variantes `*at`, só as que a arquitetura tem). Nunca `-S all`, nunca regra de controle (`-e`, `-f`, `-b`, `-D`).
- **BK-AP05.** **Pré-condições do audit.** O `learn-start` lê `auditctl -s` e recusa com o audit desligado (`enabled 0`), com as regras travadas até o reboot (`enabled 2`) ou com o modo de falha em pânico (`failure 2`: um backlog cheio pararia o kernel), a menos que se passe `--accept-panic`.
- **BK-AP06.** **O Possessio nunca reinicia a aplicação.** Um processo em execução continua sem confinamento até a próxima partida; a situação do sujeito fica `pending_restart`, e a janela de aprendizado não conta. Situações relatadas: `learning`, `pending_restart`, `enforce`, `not_running`, `other_profile`, `mixed`.

O `learn-stop` remove as regras pela chave, apaga o arquivo de regras e descarrega o perfil complain; um perfil que já não é o de aprendizado (enforce aplicado) é mantido (BK-AP39).

## 4. Observação (`BK-AP07..AP14`)

- **BK-AP07.** **Níveis e silêncio.** O tracer relata, para cada fonte, `ok`, `no_events`, `silent_1h` ou `unreadable`. Um nível que para é uma **interrupção**: nunca se presume que voltou, a console conta contra a prontidão, e o coletor levanta alarme (`learn.level_lost`). Na primeira execução o daemon começa do fim de cada log, para que um acúmulo antigo nunca seja lido como novo.
- **BK-AP08.** **Identidade e transporte**: chave própria, cadeia própria, spool com limite de bytes, mTLS com a chave do coletor fixada (§2).
- **BK-AP09.** **Batimento** a cada 60 s com a versão e a camada do tracer (`tracer`), para que um tracer calado seja visto como um sensor calado.
- **BK-AP10.** **Categorias**: `exec` (programas iniciados), `file` (caminhos com letras de acesso `r w a m l k x`), `net` (famílias e, pelo audit, destinos), `cap` (capabilities usadas).
- **BK-AP11.** **Mensagens do AppArmor** (`apparmor="ALLOWED"` ou `"DENIED"`, do log de audit ou do `kern.log` como tipo 1400) são lidas só para o perfil do sujeito e seus filhos (`possessio.<nome>//null-...`). Uma linha que não casa exatamente é recusada, nunca adivinhada.
- **BK-AP12.** **Eventos do audit** são agrupados pelo serial e lidos só quando trazem uma das três chaves. Valores entre aspas são mantidos; valores hexadecimais sem aspas são decodificados; endereços de socket são decodificados do hex; o sufixo enriquecido (depois de `0x1d`) é descartado.
- **BK-AP13.** **Linhas de comando são mascaradas** antes de sair do servidor: o valor de `-p<valor>` e de toda opção cujo nome contém `pass`, `pwd`, `secret`, `token` ou `key`, inclusive dentro de strings `sh -c`; no máximo 512 bytes.
- **BK-AP14.** **Agregação.** Os itens são somados na memória (contadores, letras de acesso, primeira e última vez) e enviados a cada 5 minutos em páginas de no máximo 100 itens. Acima de um teto, os itens novos são contados como descartados; uma página com descarte é uma interrupção.

## 5. Alertas fortes e itens que pedem uma pessoa (`BK-AP20..AP24`)

- **BK-AP20.** **Um shell aberto pelo runtime é alerta na hora**, selado num envelope próprio sem esperar a próxima página, durante o aprendizado e depois dele. Sob AppArmor, o próprio perfil atribui o exec ao sujeito. Só com audit, o `/proc/<ppid>/exe` do pai precisa ser o executável do sujeito, ou o pai já saiu (o caso comum de `Runtime.exec` seguido de saída). No máximo 50 alertas por ciclo; o resto é contado.
- **BK-AP21.** **Classes de programa**, pelo nome base, ignorando sufixos de versão: shells (`sh`, `bash`, `dash`, `ash`, `ksh`, `zsh`, `csh`, `tcsh`, `busybox`), interpretadores (`python*`, `perl*`, `ruby`, `php*`, `node`, `lua`, `tclsh`, `awk` e variantes, `jrunscript`, `jshell`, `groovy`), ferramentas de download e acesso remoto (`curl`, `wget`, `nc`, `ncat`, `netcat`, `socat`, `telnet`, `ftp`, `tftp`, `scp`, `sftp`).
- **BK-AP22.** **Escritas fora dos lugares esperados** (os diretórios graváveis declarados) são marcadas `unexpected_write`. **Executar um arquivo que o sujeito escreveu** é o alerta `exec_file_written`.
- **BK-AP23.** **Uma pessoa decide** cada item marcado e cada alerta forte: permitir (entra no perfil) ou negar (entra como `audit deny`), sempre com motivo, por um administrador da console, registrado na trilha de auditoria da console. Um alerta forte cujo item nunca chegou também aparece na lista.
- **BK-AP24.** **Limites no coletor**: chaves com no máximo 256 caracteres, páginas com no máximo 100 itens, toda linha abaixo do limite de 64 KiB da console. Alarmes: `learn.shell_exec` e os outros tipos de alerta, `learn.dropped`, `learn.level_lost`, `learn.enforce_<resultado>`.

## 6. Prontidão e perfil positivo na console (`BK-AP15..AP19`, `BK-AP25..AP29`)

A tela **Perfil aprendido** da console lista os sujeitos e, para cada um, as linhas de prontidão, os itens marcados com a decisão, os alertas fortes, o texto do perfil com o SHA-256 e o número de regras, e o comando.

- **BK-AP15.** **Janela**: 35 dias com todo processo em `learning`, contados do primeiro relato nessa situação (`-learn-window-days`). **Período quieto**: os últimos 14 dias sem item novo (`-learn-quiet-days`).
- **BK-AP16.** **Rotinas raras**: o tracer lê uma vez por dia as tarefas agendadas da conta do sujeito (crontab do sistema, `/etc/cron.d`, crontab da conta), com as linhas de comando mascaradas. Cada uma precisa ser **vista rodando** (o programa aparece entre os itens de exec do sujeito) antes de o perfil ficar pronto; a tela lista as que não foram vistas.
- **BK-AP17.** **Continuidade**: nenhuma interrupção (BK-AP07, BK-AP14) no período quieto, e o teto de itens da console não atingido.
- **BK-AP18.** **Pronto** só quando todas as linhas valem: nome válido, em complain, janela, período quieto, continuidade, rotinas, decisão em todo item marcado, alertas fortes revisados.
- **BK-AP19.** O **comando** só é entregue para um perfil pronto. Um administrador pode pedir antes marcando *antecipado* e escrevendo um motivo; fica registrado como `profile_command_early`, e a tela avisa que rotinas raras podem quebrar.
- **BK-AP25.** **Perfil positivo**: um único bloco de perfil chamado `possessio.<nome>`, com o mesmo anexo do perfil de aprendizado (BK-AP03), incluindo só `<tunables/global>` e `<abstractions/...>`; regras de arquivo para o que foi visto ou permitido; programas iniciados só com `ix` (herdam o perfil, nunca saem dele); shells, interpretadores e ferramentas de download que ninguém permitiu entram como `audit deny <caminho> x,`.
- **BK-AP26.** **Generalização**: num caminho, sequências de dígitos, UUIDs, hexadecimais longos e datas viram `*`; um diretório com mais de 50 filhos distintos vira `dir/*`. Caminhos sob `/etc`, `/root`, `/home`, `/boot` e `/proc/sys` ficam exatos. Uma chave que não é caminho absoluto, ou que tem caracteres de controle, curingas, colchetes, chaves, aspas, vírgulas, `#`, `^` ou barra invertida (caracteres que mudam o sentido no AppArmor), nunca vira regra; aparece como deixada de fora.
- **BK-AP27.** **Rede**: as regras do AppArmor levam só famílias e tipos (`network inet stream,`). Destinos são mostrados, não impostos aqui; fechar a saída é o bloqueio de egresso do S-0037.
- **BK-AP28.** **Capabilities**: só as vistas.
- **BK-AP29.** **Persistência**: a console grava o que aprendeu (`learn-state.json`) a cada minuto e no desligamento, para que uma janela maior que o log do coletor sobreviva a reinícios; uma linha reprocessada depois de um reinício não conta duas vezes (sequência por tracer). O texto do perfil não tem hora de montagem: o mesmo aprendizado dá os mesmos bytes e o mesmo hash.

## 7. Aplicação em enforce (`BK-AP30..AP33`)

- **BK-AP30.** **A console nunca escreve no servidor.** Entrega o arquivo do perfil só para o hash que o administrador viu, e o comando:

  ```
  possessio-tracer enforce --config /etc/possessio-tracer/tracer.json --subject <nome> --profile ./possessio.<nome> --sha256 <hash>
  possessio-tracer rollback --config /etc/possessio-tracer/tracer.json --subject <nome>
  ```

  Um pedido com hash diferente do montado agora é recusado (`profile_changed`).
- **BK-AP31.** O tracer só escreve arquivos chamados `possessio.*` no diretório do AppArmor, e nunca sobrescreve um que não escreveu (confere o próprio cabeçalho).
- **BK-AP32.** **Antes de carregar**, o tracer confere: o SHA-256 do arquivo igual a `--sha256`; exatamente um bloco de perfil, com o cabeçalho que o anexo do sujeito exige; includes só de `<tunables/global>` e `<abstractions/...>`; sem a flag `complain`; sem `->`, `change_profile` ou `change_hat`; permissões de arquivo só de `r w a m l k` e `ix`; nenhuma regra de permissão para uma classe inteira (`capability,`, `network,` ou `file,` sem lista, regra de arquivo em `/**`, `/*` ou `/{...}`), que um perfil editado à mão poderia trazer. Depois o `apparmor_parser -Q -K` analisa o arquivo sem carregar.
- **BK-AP33.** **Confirmação e retorno**: o administrador digita o nome do sujeito; o perfil atual vira a cópia de retorno; o novo é carregado com `apparmor_parser -r`, que troca o perfil dos processos que já rodam sob ele (sem reinício). Uma carga que falha restaura a cópia. Todo resultado (`applied`, `refused`, `failed`, `rolled_back`) vai para a console. Depois do enforce, negações do AppArmor ao sujeito são o alerta `enforce_denied`.

## 8. Serviço e empacotamento (`BK-AP38..AP40`)

- **BK-AP38.** O serviço `run` roda como root com conjunto limite de `CAP_DAC_READ_SEARCH` (ler o log de audit) e `CAP_SYS_PTRACE` (ler `/proc/<pid>/exe` de outra conta), `NoNewPrivileges`, `ProtectSystem=strict`, gravando só no próprio diretório de estado, com prioridade baixa de CPU e E/S e 128 MiB de memória. Os comandos que mudam o host rodam no terminal, não no serviço.
- **BK-AP39.** O `learn-stop` desfaz o `learn-start` (§3).
- **BK-AP40.** Empacotado como `possessio-tracer` (deb, rpm, apk, tar.gz; scripts SysV e OpenRC) como os outros componentes opcionais. O tracer roda `apparmor_parser` e `auditctl` só a partir de `/sbin` ou `/usr/sbin`, com argumentos fixos.

## 9. Equivalente em SELinux no RHEL e no CentOS (`BK-AP34..AP37`)

O AppArmor não existe no RHEL e no CentOS. O mesmo aprendizado fica especificado com SELinux; a primeira versão aprende **só com auditd** ali (a §4 não muda) e relata o modo do SELinux como um nível.

- **BK-AP34.** **O auditd funciona igual**: as mesmas regras (BK-AP04), as mesmas pré-condições (BK-AP05), os mesmos itens e alertas. O alerta de shell só com audit segue o BK-AP20.
- **BK-AP35.** **Sujeito sem confinamento** (`unconfined_service_t` ou `initrc_t`, comum numa aplicação iniciada por script próprio): aprender exige um **domínio novo** para ele (um módulo com o tipo do executável e do domínio, a transição a partir do serviço, e o domínio marcado `permissive` só para ele), um rótulo de arquivo (`semanage fcontext` e `restorecon`) e um reinício da aplicação. Como isso muda rótulos e exige reinício, o tracer **imprime** o módulo e os comandos e nunca os carrega sozinho. Modo permissivo global (`setenforce 0`) é recusado.
- **BK-AP36.** **Sujeito confinado** (por exemplo `httpd_t`, `tomcat_t`): nunca vira permissivo. O aprendizado usa um módulo `auditallow` para as regras do domínio, que registra o que a política já concede e não muda nada. O `semodule -DB` (desliga todo `dontaudit`) é global e não é usado.
- **BK-AP37.** **Enforce**: a console monta um módulo (`.te`) a partir dos registros AVC da janela, com a mesma generalização (BK-AP26), as mesmas decisões de pessoa (BK-AP23) e as mesmas conferências antes de carregar (hash, um módulo com o nome do sujeito, nenhum `allow` sobre tipos fora do domínio do sujeito, nem `typebounds` nem `permissive`); o administrador carrega com `semodule -i` pelo tracer e tira a marca `permissive`. O retorno remove o módulo.

## 10. Fora daqui

- O módulo SELinux da §9 está especificado, não construído.
- Rascunhos de seccomp e os níveis eBPF, fanotify e ptrace do S-0031 continuam lá.
- Este perfil não impõe destinos de saída (BK-AP27).
- A console não empurra nem assina ordens para o tracer: é um desvio deliberado do ponto 3 do S-0031 (S-0051).

## 11. Ameaças

| ID | Ameaça | Mitigação | Regras | Residual |
| --- | --- | --- | --- | --- |
| ST-580 | Um atacante ativo durante a janela faz um shell ou uma escrita na raiz web ser aprendido e depois permitido | Shells, interpretadores, ferramentas de download, escritas inesperadas e execução de arquivo escrito são marcados e pedem decisão de uma pessoa com motivo; alerta forte na hora | BK-AP20..AP23 | Média |
| ST-581 | A janela perde uma rotina rara e o enforce derruba a aplicação no primeiro dia do mês | Janela e período quieto, tarefas agendadas lidas do host precisam ser vistas rodando, comando antecipado só com motivo e aviso, comando de retorno | BK-AP15..AP19, BK-AP33 | Média |
| ST-582 | O anexo por caminho confina todo serviço de um runtime compartilhado | Recusa quando outras contas rodam o executável; anexo pela unidade; o cabeçalho do enforce precisa bater com o anexo do aprendizado | BK-AP03, BK-AP32 | Baixa |
| ST-583 | O aprendizado enfraquece um confinamento em vigor | Recusado para sujeitos sob outro perfil ou rótulo, ou misturados; nunca permissivo global; domínios SELinux confinados usam `auditallow` | BK-AP02, BK-AP35, BK-AP36 | Baixa |
| ST-584 | Um arquivo de perfil alterado ou forjado é aplicado (transição para sem confinamento, include estranho, segundo perfil) | Hash mostrado pela console e conferido pelo tracer; conferências estruturais; análise sem carregar antes | BK-AP30, BK-AP32 | Baixa |
| ST-585 | O tracer sobrescreve um perfil da distribuição ou do cliente | Só arquivos `possessio.*`, nunca um que ele não escreveu | BK-AP31 | Baixa |
| ST-586 | As regras de audit enchem o backlog e, em modo pânico, param o kernel | Recusa em modo pânico sem consentimento explícito; regras filtradas por uid e por modo de escrita; sem `-S all` | BK-AP04, BK-AP05 | Média |
| ST-587 | Um nível perdido ou itens descartados fazem a janela parecer completa | Níveis relatados, silêncio nunca dado como encerrado, interrupções contam contra a prontidão | BK-AP07, BK-AP14, BK-AP17 | Baixa |
| ST-588 | Caminhos ou nomes hostis nos logs viram regra ou marcação | Leitura estrita, chaves com caracteres especiais nunca viram regra, a console só escreve texto | BK-AP11, BK-AP26 | Baixa |
| ST-589 | Segredos em linhas de comando saem do servidor | Máscara antes de selar, limite de tamanho | BK-AP13 | Média |
| ST-590 | Envelopes forjados ou repetidos do tracer envenenam o perfil | Chave e cadeia próprias, coletor fixado, sequência por tracer na console | BK-AP08, BK-AP29 | Baixa |
| ST-591 | Um operador da console, ou alguém com sessão roubada, aprova um item malicioso ou gera o comando antes | Só administradores decidem e geram; motivo obrigatório; trilha de auditoria; o comando ainda exige root no servidor e o nome digitado | BK-AP19, BK-AP23, BK-AP33 | Média |
| ST-592 | O serviço privilegiado é abusado pelos seus leitores de log | O serviço só lê logs, com duas capabilities, sem porta aberta, sem ordem pela rede | BK-AP38 | Baixa |
| ST-593 | A ferramenta reinicia a aplicação e ela falha numa hora ruim | O Possessio nunca reinicia; `pending_restart` aparece | BK-AP06 | Baixa |
| ST-594 | O enforce falha no meio e deixa a aplicação sem perfil ou com um perfil quebrado | Análise antes da carga, cópia de retorno, restauração na falha, resultado relatado | BK-AP33 | Baixa |
| ST-595 | Um perfil que permite demais é tomado por endurecimento | Perfil positivo, filhos só `ix`, `audit deny` para programas perigosos, rede imposta em outro lugar e dito isso | BK-AP25, BK-AP27 | Média |
| ST-596 | O estado de aprendizado se perde num reinício da console e zera a janela, ou repetições contam duas vezes | Gravado a cada minuto e no desligamento, sequência por tracer | BK-AP29 | Baixa |
| ST-597 | O perfil na tela difere do que está no comando | Texto determinístico, hash no download e no comando, recusa de hash diferente | BK-AP29, BK-AP30 | Baixa |
| ST-598 | Itens ou alertas demais esgotam o coletor ou a console | Tetos por página, por chave, por ciclo; descartes contados | BK-AP14, BK-AP20, BK-AP24 | Baixa |
| ST-599 | No RHEL/CentOS alguém põe o sistema inteiro em permissivo para aprender | Recusado pela especificação; o tracer imprime um módulo por domínio e nunca o carrega | BK-AP35 | Média |

## 12. Testes

| Teste | O quê | Regras |
|---|---|---|
| NT-126 | Um shell aberto pelo runtime, visto pelo audit, levanta o alerta na hora; a linha de comando sai mascarada | BK-AP12, BK-AP13, BK-AP20 |
| NT-127 | Mensagens do AppArmor em complain lidas do `kern.log`; filhos do perfil atribuídos ao sujeito | BK-AP11, BK-AP20 |
| NT-128 | Escritas fora dos diretórios declarados são marcadas; executar um arquivo escrito é alerta | BK-AP12, BK-AP22 |
| NT-129 | A agregação soma contadores e letras de acesso e conta descartes acima do teto | BK-AP14 |
| NT-130 | Regras de audit por arquitetura e por uid, nunca regras de controle; recusa com audit desligado, travado ou em pânico | BK-AP04, BK-AP05 |
| NT-131 | O perfil de aprendizado é complain; um perfil de enforce com transição, include estranho, segundo bloco, complain, anexo errado ou regra que libera uma classe inteira é recusado | BK-AP03, BK-AP32 |
| NT-132 | Situação do sujeito pelos rótulos em `/proc`; outras contas no mesmo executável contadas; tarefas agendadas lidas e mascaradas | BK-AP06, BK-AP16 |
| NT-133 | Linhas de log hostis ou quebradas são recusadas, nunca adivinhadas; `FuzzParseLine` e `FuzzAssembleEvents` na lane de fuzz: sem pânico, saída limitada pela entrada | BK-AP11, BK-AP12 |
| NT-134 | O `learn-start` exige root, recusa outros perfis, executáveis compartilhados e arquivos alheios, carrega regras e perfil | BK-AP01..AP06, BK-AP31 |
| NT-135 | O `enforce` só aplica o arquivo com o hash da console, depois das conferências e do nome digitado; o retorno restaura | BK-AP30..AP33 |
| NT-136 | O daemon começa do fim dos logs, pagina a cada 5 minutos, alerta na hora, relata os níveis | BK-AP06, BK-AP14, BK-AP20 |
| NT-137 | O coletor transforma envelopes `learn_*` em linhas limitadas com alarmes | BK-AP07, BK-AP20, BK-AP24 |
| NT-138 | Prontidão: janela contada só em complain, rotinas, decisões e alertas | BK-AP15..AP18, BK-AP23 |
| NT-139 | Texto do perfil: positivo, generalizado, `ix`, `audit deny`; os mesmos bytes a qualquer hora; sem caminho para sujeito anexado pela unidade | BK-AP03, BK-AP25..AP29, BK-AP32 |
| NT-140 | Chaves hostis nunca viram regra; muitos arquivos se agrupam | BK-AP26 |
| NT-141 | O aprendizado da console sobrevive a um reinício e a uma repetição; linhas do coletor, estado gravado e corpos das rotas passam pelo parser estrito (duplicados, lixo depois do objeto, UTF-8 inválido, membros não declarados nos pedidos) | BK-AP24, BK-AP29 |
| NT-142 | Perfil de referência: montado pela console e aceito pelas conferências do tracer (um arquivo usado pelos dois módulos) | BK-AP32 |
| NT-143 | Rotas da console: decisões exigem administrador e motivo, o comando recusa outro hash e exige antecipação com motivo antes da prontidão, download só para o hash mostrado, linhas de auditoria | BK-AP19, BK-AP23, BK-AP30 |
| NT-144 | Laboratório, proposto: Ubuntu 16.04 com AppArmor e auditd, uma aplicação JVM iniciada pela unidade; uma requisição que roda `sh -c id` vira alerta em um ciclo; o enforce depois da janela nega | BK-AP03, BK-AP20, BK-AP33 |
| NT-145 | Laboratório, proposto: CentOS 7 com SELinux enforcing; aprendizado só com auditd; o `learn-start` nunca muda o modo do SELinux | BK-AP34..AP36 |

## 13. Implementação

Branch `feat/sensor-learn`: `go/sensor/internal/learn` (leitura, classificação, regras, situação do host), `go/sensor/cmd/possessio-tracer`, os eventos `learn_*` no `possessio-collector`, `go/console/learnprofile` e a tela **Perfil aprendido** da console. NT-126..NT-143 rodam com `go test`; NT-144 e NT-145 exigem máquinas de laboratório e não foram rodados.

### Comparação textual local de perfis

Na tela de perfil aprendido do console, selecione um perfil gerado anteriormente
para o mesmo assunto e compare com o candidato exibido (com seu SHA-256).
O arquivo é lido como UTF-8 no navegador e nunca é enviado ao servidor. A
comparação é apenas textual: não interpreta permissões nem estabelece
equivalência de políticas, e não aprova nem aplica o perfil.

Linhas adicionadas pertencem ao candidato; removidas pertencem ao arquivo
anterior. Duplicatas contam por ocorrência. Mudanças na ordem de linhas
compartilhadas são indicadas separadamente. Finais CRLF e linhas vazias são
normalizados; indentação, comentários e includes permanecem literais. O limite
é 2 MiB de UTF-8 e 25.000 linhas, incluindo vazias. Cada lista de adições ou
remoções mostra até 100 exemplos, preservando a contagem total. Arquivos sem
uma única declaração `profile possessio.<assunto>` correspondente ao assunto
selecionado, ou sem chave final, são recusados. Isso não valida AppArmor.

Execute os testes específicos na raiz do repositório:
`bun test go/console/profile-diff.test.cjs`.
