# Shirudo no servidor web legado: aprende antes, recusa depois (`BK-SL`)

[English](shirudo-legacy.md) · **Português (Brasil)**

Estende [protected-base.pt-BR.md](protected-base.pt-BR.md) §6 (S-0053) e aplica as regras do perfil aprendido
([sensor-profile.pt-BR.md](sensor-profile.pt-BR.md), S-0031; [sensor-learn.pt-BR.md](sensor-learn.pt-BR.md), S-0051) à
contenção no kernel. Código: `go/sensor/internal/shirudo`, `possessio-tracer shirudo`. Lab:
`lab-dvwa/falhas-2026/SHIRUDO-LEGADO.md`. Onde as duas línguas divergem, vale o inglês.

## 1. Por quê

O Possessio põe a borda na frente do servidor web legado, mas dois caminhos pulam a borda: o pedido que chega direto
no servidor (endereço que ficou alcançável, VPN, vizinho na mesma rede) e o momento depois de um exploit, quando o
worker web já roda o código do atacante. A máquina da borda já recusa o que um processo explorado faz em seguida
(BK-PB). Este documento dá ao servidor legado a mesma recusa, montada a partir do que a aplicação foi vista fazendo
em vez de uma lista escrita à mão, e tranca a porta da aplicação para só a borda alcançá-la.

Nada aqui pode quebrar a aplicação. Toda parte começa em observação, que registra o que recusaria e não muda nada; a
recusa só vem depois das regras de promoção do perfil aprendido, e um comando a desfaz.

## 2. O que é recusado, por classe e por perfil

A política tem uma parte fixa, igual para todo worker web e independente de CVE, e uma parte aprendida.

| Regra | Gancho (Tetragon) | Fixa ou aprendida | Em bloqueio recusa com |
|---|---|---|---|
| O worker e seus descendentes executam só o worker e os programas do perfil | `security_bprm_creds_for_exec` | aprendida (lista de exec) | `Sigkill` do processo que executa: o filho do fork, nunca o worker (o gancho não falha) |
| Nenhuma escrita abaixo de uma raiz web | registrada em `security_file_permission` (`MAY_WRITE`, caminho resolvido); recusada no `openat` para escrita ou criação e no `renameat2` para dentro da raiz | fixa (as raízes são declaradas) | `EPERM` na syscall |
| Nenhum socket SCTP, nenhum socket AF_ALG | `socket` (antes de o kernel carregar o módulo) | fixa | `EPERM` |
| Nenhuma carga de módulo do kernel | `finit_module`, `init_module`; pedidos de carga automática registrados em `security_kernel_module_request` | fixa | `EPERM` |
| Saída IPv4 só para o loopback e os destinos do perfil, TCP e UDP (porta 53 fica com o resolvedor) | `connect` | aprendida (destinos) | `EPERM` |
| Só loopback, a borda e as origens administrativas chegam às portas da aplicação | tabela netfilter, observada por `inet_csk_accept` | borda e admin declaradas; origens vistas são aprendidas | `drop` |

O bloqueio recusa na syscall com `EPERM` onde o kernel lista a syscall para injeção de erro (os kernels testados
listam `openat`, `renameat2`, `socket`, `connect` e as syscalls de módulo; os ganchos LSM não estão na lista): a
chamada falha e o processo continua, então um worker de processo único (node, ruby) nunca é morto. Onde a syscall não
está listada, o bloqueio só registra aquele motivo, e a sonda diz isso. O único gancho que mata é o do exec, e o
processo que ele mata é o filho que ia virar o programa proibido.

As classes de worker são `nginx` (nginx, openresty), `httpd` (httpd, apache2, lighttpd; o PHP no mod_php é desta
classe), `php-fpm` (php-fpm, php-cgi), `node`, `ruby` (ruby, puma, unicorn) e `python` (python, gunicorn, uwsgi). O
worker é reconhecido pelo caminho do executável e pelo `followChildren` do Tetragon, então tudo que ele inicia fica
coberto.

## 3. Regras

| ID | Regra |
|---|---|
| BK-SL01 | `possessio-tracer shirudo` faz parte do tracer opcional e privilegiado (S-0051). O sensor continua sem privilégio e sem eBPF (S-0026). |
| BK-SL02 | Um perfil nomeia um sujeito, sua classe (§2), os executáveis do worker (até 8, todos da classe), os programas que ele pode executar (até 64), as raízes web (até 8, nunca `/`), os destinos de saída (IPv4, até 64, prefixo /8 ou maior) e, opcionalmente, a tranca de entrada (portas, borda, admin). |
| BK-SL03 | **Sonda, só por arquivos.** Kernel ≥ 5.8, `/sys/kernel/btf/vmlinux` e o agente do Tetragon e o `tetra` presentes dão o nível `ebpf`; qualquer outra coisa é `fallback` com os motivos (`kernel_below_5.8`, `no_btf`, `no_tetragon`, `no_tetra_cli`). A lista de injeção de erro (`/sys/kernel/debug/error_injection/list`) decide por gancho se o bloqueio recusa com `EPERM` ou mata. Um host `fallback` lê numa frase que a contenção pós-invasão não está no kernel dele e que ele fica com o sensor e a cerca; ali só vale a tranca de entrada por netfilter. |
| BK-SL04 | **Aprender é observar.** As políticas de observação só disparam no que o perfil atual recusaria, então um perfil vazio em observação registra todo exec, escrita em raiz web, conexão de saída e conexão aceita do worker. `shirudo learn` lê o export JSON do Tetragon, só eventos das políticas do próprio sujeito (pelo nome), a partir do início da observação; linha que não decodifica é contada, nunca adivinhada. |
| BK-SL05 | O perfil guarda só o que foi visto. O arquivo é JSON estrito (`possessio-shirudo-legacy/1`): chave duplicada, membro desconhecido, dado sobrando e UTF-8 inválido são recusados. As listas são ordenadas ao gravar: o mesmo aprendizado dá os mesmos bytes. |
| BK-SL06 | Caminhos do perfil são absolutos, limpos e restritos a `[A-Za-z0-9._/+@-]`, até 255 bytes: nada que mude o sentido da política. |
| BK-SL07 | **Nunca entra sozinho** (como BK-N191 e BK-AP21): shell, interpretador ou ferramenta de download iniciado pelo worker, destino público, escrita em raiz web, origem fora da tranca, socket SCTP ou AF_ALG, carga de módulo e qualquer programa que um shell ou interpretador rode (a carga do `sh -c`). Ficam marcados com contagem e só entram no perfil por edição de uma pessoa. |
| BK-SL08 | Uma passada de aprendizado que acrescenta item grava `last_new`; conta contra o período quieto (BK-SL21). |
| BK-SL10 | Dois modos. **Observar**: só ações `Post` e a tabela netfilter só registra e conta; nunca muda o que a aplicação pode fazer, então pode ser carregado sem esperar ninguém (BK-N180). **Bloquear**: as ações do §2. |
| BK-SL11..SL16 | As políticas do §2, uma por motivo, com nome `possessio-legado-<sujeito>-<motivo>-<modo>`. |
| BK-SL17 | O conjunto de um perfil e um modo tem SHA-256 sobre nomes e bytes; a geração é determinística. |
| BK-SL20 | **Janela**: bloquear exige 35 dias desde o início da observação. |
| BK-SL21 | **Quieto**: bloquear exige os últimos 14 dias sem recusa prevista e sem item novo. |
| BK-SL22 | **Rotinas raras**: toda rotina declarada no perfil precisa estar marcada como vista rodando. |
| BK-SL23 | **Bloqueio antecipado** é do operador, no servidor: `apply --mode block --early --reason TEXTO`. O motivo é obrigatório, fica no estado do tracer com `early: true` e aparece na saída do `apply`. Antecipar pula a espera, nunca a observação: sem início de observação registrado, o bloqueio é recusado mesmo com `--early`. |
| BK-SL24 | O bloqueio lê as recusas previstas no export desde o início da observação; sem `--events` o bloqueio é recusado, salvo antecipado. |
| BK-SL25 | As políticas novas entram antes de as do outro modo saírem; uma falha remove o que a rodada acrescentou e mantém o estado anterior. O estado (modo, modo anterior, hash, nível, políticas, backend de entrada, início da observação, antecipado e motivo) fica por sujeito. |
| BK-SL26 | **Rollback em um comando**: `shirudo rollback --subject S` leva o bloqueio de volta à observação com o último perfil aplicado; `--all` (ou a partir da observação) remove todas as políticas e a tranca de entrada. |
| BK-SL30 | **Tranca de entrada.** Só loopback, a borda e as origens administrativas chegam às portas da aplicação; outras origens são registradas e contadas em observação e descartadas em bloqueio, inclusive conexões já estabelecidas. Conteúdo HTTP nunca é inspecionado no kernel; isso fica com a borda. |
| BK-SL31 | A tranca é netfilter nos dois níveis: tabela `nft` `possessio_legado_in_<sujeito>` (cadeia base no gancho input, prioridade -10, carregada de uma vez com `nft -f`), ou cadeias `iptables`/`ip6tables` `PSL-<SUJEITO>-<porta>` saltadas da primeira posição do `INPUT` onde não há `nft`. No nível `ebpf` o Tetragon observa as conexões aceitas com o par (`inet_csk_accept`); ele não descarta pacote. |
| BK-SL32 | A tranca nunca toca as portas 22, 3389, 5985 e 5986, nem porta fora do perfil, nem tabela ou cadeia que não criou. |
| BK-SL33 | **Nunca cortar a borda.** O bloqueio é recusado se a borda não foi vista conectando durante a observação, nem tem conexão estabelecida numa porta trancada no namespace na hora de aplicar (conexão de pool aberta antes da observação nunca mostra accept); `--accept-unseen-edge` passa por cima de propósito. O endereço da borda é obrigatório no perfil. |
| BK-SL34 | As origens administrativas (SSH do operador, monitoramento) são declaradas, nunca aprendidas: origem que aparece é marcada, nunca liberada sozinha. |
| BK-SL35 | A tranca e a cerca (S-0017) têm tabelas próprias; uma nunca remove a da outra. |
| BK-SL41 | O tracer grava só políticas cujo nome começa com `possessio-legado-<sujeito>-` e cujo arquivo ele escreveu (o cabeçalho dele), roda só `tetra`, `nft`, `iptables` e `ip6tables` por caminho absoluto sem shell e só mexe no seu diretório de estado. |

## 4. Ameaças

| ID | Ameaça | Mitigação | Regras | Residual |
| --- | --- | --- | --- | --- |
| ST-746 | Worker web explorado no servidor legado abre shell ou roda ferramenta deixada no disco | Exec fora do perfil aprendido recusado para o worker e descendentes | BK-SL11 | Médio: código que fica na memória do worker (PHP, Node, Ruby, Python) roda sem exec; programa do perfil pode ser abusado pelos argumentos |
| ST-747 | O worker explorado grava web shell ou muda página abaixo da raiz web | Escritas abaixo das raízes web recusadas | BK-SL13 | Médio: caminho relativo aberto de dentro da raiz, link físico e as syscalls antigas `open`/`creat`/`rename` são registrados, não recusados; diretório de upload dentro da raiz precisa sair dela |
| ST-748 | O worker explorado alcança falha do kernel por SCTP, AF_ALG ou módulo que faz o kernel carregar | Regras de socket e módulo da classe, independentes de CVE | BK-SL14, BK-SL15 | Baixo para essas famílias; outras famílias de socket continuam abertas |
| ST-749 | O worker explorado chama para fora (shell reverso, segundo estágio, exfiltração) | TCP de saída só para os destinos aprendidos | BK-SL16 | Médio: IPv6 e a porta 53 não são filtrados por esta política; destino aprendido continua alcançável |
| ST-750 | O atacante alcança a aplicação legada direto, pulando a borda | Tranca de entrada: só borda, loopback e admin declarado | BK-SL30..SL32 | Baixo: um host numa origem liberada (a própria borda, rede admin) ainda alcança |
| ST-751 | O bloqueio corta a borda ou o acesso do operador e derruba a aplicação | Borda obrigatória e vista antes do bloqueio; portas de SSH e administração remota nunca trancadas; rollback em um comando | BK-SL26, BK-SL32, BK-SL33 | Baixo |
| ST-752 | Um caminho raro não visto na janela (fechamento do mês, backup, página de erro) é recusado em bloqueio | Observação primeiro; janela de 35 dias, rotinas vistas, 14 dias quietos; rollback | BK-SL20..SL22, BK-SL26 | Médio: caminho de erro não exercitado ainda pode ser recusado (recebe `EPERM`; um exec inesperado mata só o filho) |
| ST-753 | Atacante ativo durante a janela faz shell ou destino público ser aprendido | Shells, interpretadores, ferramentas de download, programas que eles rodam, destinos públicos e escrita em raiz web nunca entram sozinhos | BK-SL07 | Médio: destino privado que o atacante alcança durante a janela é aprendido (no lab, a escuta do atacante na rede interna foi); o aprendizado só deve ler uma janela em que o operador confia, e toda linha `added` é revisada |
| ST-754 | Perfil ou linha de export forjados alargam a política (glob, aspas, rede inteira) | JSON estrito, caracteres de caminho fechados, piso de prefixo, eventos lidos só pelos nomes de política do sujeito | BK-SL04..SL06 | Baixo |
| ST-755 | O tracer remove ou troca política ou regra de firewall que não criou | Prefixo de nome e cabeçalho próprio; tabela nft e cadeias iptables próprias | BK-SL31, BK-SL35, BK-SL41 | Baixo |
| ST-756 | Um host sem eBPF é tido como contido depois de aplicar a tranca | A sonda nomeia o nível e diz, na saída do comando, que a contenção pós-invasão não está naquele kernel | BK-SL03 | Médio: ali o sensor detecta mas não recusa |
| ST-757 | Root no host legado para o Tetragon ou limpa a tabela | Fora de escopo como ST-622; o sensor relata a política e a tranca ausentes | — | Alto, como em toda base provisória |

## 5. Critérios de aceitação

1. Políticas para os quatro grupos do lab (nginx, PHP no Apache, Node, Ruby): observação só com `Post`; bloqueio recusa
   com `EPERM` nas syscalls que a sonda permite, `Sigkill` só no exec, e registra o resto; lista de exec = worker e perfil; o mesmo perfil dá o mesmo
   hash (`go/sensor/internal/shirudo`).
2. Aprendizado a partir de um export: programa e destino privado entram; shell, destino público, escrita em raiz web,
   socket SCTP e origem fora da tranca ficam marcados; a conexão da borda não é recusa prevista.
3. Bloqueio antes de 35 dias, com recusa prevista nos últimos 14 dias, com rotina não vista ou com a borda nunca vista
   é recusado; o antecipado exige motivo e fica registrado; o rollback volta para observação; `--all` remove tudo.
4. No lab, no kernel da VM colima com Tetragon: aprendizado com tráfego normal, depois o passo pós-invasão rodado
   direto no contêiner vulnerável (shell a partir do worker, gravação de web shell, SCTP, conexão de saída) é
   registrado em observação e recusado em bloqueio, e a aplicação segue respondendo pela borda; uma conexão direta
   pulando a borda é registrada em observação e descartada em bloqueio.

## 6. Limites

- Kernels abaixo de 5.8 ou sem BTF (CentOS/RHEL 7, Ubuntu 16.04 e 18.04, Debian 9 e anteriores): sem contenção por
  eBPF; só sensor, cerca e a tranca de entrada por netfilter (§3 BK-SL03).
- RHEL/Rocky/Alma 8 (4.18 com BTF portado): ainda não verificado com o Tetragon; tratado como `fallback` pela regra de
  versão até haver teste de carga registrado.
- `Override` depende de `CONFIG_BPF_KPROBE_OVERRIDE` e de a syscall estar na lista de injeção de erro; onde não está,
  o bloqueio registra aquele motivo e não o recusa.
- Saída IPv6 e a porta 53 não são filtradas pela política (como BK-PB07).
- Verificado no Ubuntu 24.04 (kernel 6.8, arm64) com o Tetragon 1.6.0; outras distribuições seguem a sonda.
