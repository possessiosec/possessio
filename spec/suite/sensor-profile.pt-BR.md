# Perfil de hardening aprendido: o sensor observa, o coletor rascunha, o monitor é automático e uma pessoa libera o enforce

[English](sensor-profile.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-29 · decisão [S-0031](adr/S-0031-sensor-learned-hardening.pt-BR.md) (**aceita** em 2026-11-29 pelo mantenedor: o sensor continua sem privilégio e um `possessio-tracer` separado, opcional e privilegiado concentra eBPF, fanotify, ptrace e a aplicação dos rascunhos; as variantes de monitor são carregadas automaticamente, o enforce é liberado na console web depois de um prazo mínimo, e o operador pode apertar antes direto no servidor). Estende [sensor.pt-BR.md](sensor.pt-BR.md) (S-0016, S-0026) e mantém todas as regras de lá. Ainda sem código.

## 1. Por quê

A maior parte das aplicações web legadas roda com muito mais do que usa: o usuário do servidor web pode iniciar qualquer programa, escrever em tudo o que é dele, abrir qualquer conexão de saída e manter capabilities que ninguém lembra de ter dado. Escrever à mão um filtro seccomp, um perfil AppArmor ou um módulo SELinux para uma aplicação assim é lento e quebra a aplicação no primeiro caminho em que ninguém pensou.

O sensor já roda nesse host. Esta especificação permite que ele **observe o que a aplicação faz de verdade** (chamadas de sistema, arquivos, rede, processos filhos, capabilities) e que o coletor transforme as observações em **rascunhos** de hardening para as ferramentas que o host já tem. Cada rascunho é carregado **automaticamente num modo de monitor** que nunca enfraquece o que está em vigor, aparece na console web do Possessio com o que ele bloquearia e fica semanas assim. Depois de um prazo mínimo, uma pessoa libera o enforce pela console, um artefato por vez; antes desse prazo, o operador pode apertar direto no servidor, com registro.

O risco principal não é a ferramenta. É o **caminho raro**: o fechamento mensal, o backup semanal, a página de erro, a renovação de certificado, o teste de recuperação de desastre. O que a janela de observação não viu vira bloqueio no enforce. A maior parte das regras abaixo existe por isso (§8).

## 2. O kernel decide o que dá para ver

O eBPF roda dentro do kernel do host onde é carregado. Um sensor num servidor legado depende, portanto, do kernel **desse servidor**, não do kernel do gate nem do coletor. Programas CO-RE e o Tetragon precisam da informação de tipos BTF do kernel em execução: na prática um kernel 5.x compilado com ela (o RHEL 8 tem backport no 4.18). RHEL e CentOS 7 (3.10), CentOS 6 (2.6.32), Ubuntu 16.04 (4.4) e Ubuntu 18.04 (4.15) não têm. Os pisos do sensor continuam onde a S-0016 e a S-0026 os puseram (kernel 2.6.32 e 3.2, binário estático, sem interpretador), então o aprendizado precisa funcionar em **camadas**, detectadas no host, cada uma dizendo o que perde.

## 3. Arquitetura

```mermaid
flowchart LR
    subgraph host["Host legado (TB10)"]
        app["Aplicação web<br/>httpd, nginx, php-fpm, Tomcat"]
        s["possessio-sensor<br/>sem privilégio: log de auditoria,<br/>log do LSM, /proc, export do Tetragon"]
        t["possessio-tracer (opcional)<br/>privilegiado, só Linux:<br/>eBPF, fanotify, ptrace"]
        app -. "observada" .-> s
        app -. "observada" .-> t
        t -- "conjuntos agregados,<br/>socket local" --> s
    end
    s -- "envelopes assinados<br/>(tipo profile_obs)" --> col
    subgraph sup["Host suportado (S-0011)"]
        col["Coletor + perfilador<br/>generaliza, mede cobertura,<br/>rascunha, assina"]
        col --> con["Console web<br/>bloqueios previstos, prontidão,<br/>liberar enforce"]
    end
    op["Operador"] --> con
    t -- "busca comandos assinados<br/>(GET, mTLS)" --> con
    op -. "aperto antecipado,<br/>comando local" .-> t
```

- O **`possessio-sensor`** mantém todas as regras do sensor.pt-BR.md: sem privilégio, sem socket de escuta, sem canal de comando, sem processo filho. Ganha leitores para logs e arquivos que o operador já o deixa ler.
- O **`possessio-tracer`** é um binário novo, separado e opcional, no molde do `possessio-fence` (S-0017): só Linux, privilegiado por capabilities estreitas, sem socket de escuta. Tem dois papéis. **Observar**: os níveis L1, L4 e L6 abaixo, entregando observações agregadas ao sensor por um socket Unix local do usuário do sensor; o sensor assina e envia. **Aplicar**: busca comandos assinados na console, como o fence faz, e carrega a variante de monitor ou de enforce de um pacote com as ferramentas do próprio host (§9). É o único componente do Possessio que muda o hardening do host.
- O **perfilador** roda no coletor, num host suportado. Generalização, medida de cobertura e geração de rascunho nunca rodam no host legado.
- A **console web** mostra os rascunhos de cada sujeito, os bloqueios previstos, a prontidão e os comandos que o tracer vai rodar, e é onde uma pessoa libera o enforce.
- O **operador** decide. No servidor, o comando local do tracer permite apertar antes do prazo mínimo (BK-N186).

## 4. Níveis de coleta (`BK-N13x`)

Os níveis não se excluem: o sensor usa todo nível que a sonda (§5) achar funcionando e junta os resultados. Cada observação diz de que nível veio, e cada rascunho registra os níveis por trás dele.

| Nível | Onde | Precisa de | Vê | Perde | Custo no host |
|---|---|---|---|---|---|
| **L1 · eBPF** | tracer | BTF em `/sys/kernel/btf/vmlinux`, kernel ≥ 5.8 para o ring buffer e `CAP_BPF` (RHEL 8 4.18 aceito depois do teste de carga), `CAP_BPF` + `CAP_PERFMON` (ou `CAP_SYS_ADMIN` abaixo do 5.8) | Todo número de chamada de sistema por sujeito, exec com argumentos, abertura de arquivo com flags e resultado, `connect`/`bind`/`accept` com endereços, verificação de capability com resultado, processos de vida curta | Quase nada nessas categorias. Nunca o conteúdo de nada | Baixo a médio; limitado pela agregação no kernel (BK-N152) |
| **L1t · export do Tetragon** | sensor | Tetragon já instalado pelo cliente, com o arquivo de export JSON legível pelo grupo do sensor | O que as TracingPolicies carregadas cobrem. O Possessio fornece uma política de aprendizado (exec, arquivo, rede, capabilities) que o operador pode carregar | Chamadas de sistema que nenhuma política engancha; o que o Tetragon descartar | O do próprio Tetragon |
| **L2 · auditoria** | sensor | `auditd` rodando, log de auditoria legível por `log_group` (BK-N21), regras impressas pelo Possessio e instaladas pelo operador | `execve` com argumentos, `open`/`openat`/`creat`/`unlink`/`rename` com resultado, `connect`/`bind` com `saddr`, por `uid` ou `exe` (`-F exe` onde o kernel suporta) | O conjunto completo de chamadas (só as listadas; `-S all` é recusado por padrão, §4.1), as capabilities de fato usadas, tudo o que cair durante um estouro do backlog | Médio; alto para chamadas de arquivo em host carregado, daí os filtros nas regras |
| **L3 · LSM em modo de aprendizado** | sensor | AppArmor com perfil `complain` para um sujeito **sem confinamento**; SELinux com módulo `auditallow` no domínio de um sujeito **confinado** (registra o que a política permite, sem mudar nada) ou um domínio novo carregado **permissive** para um sujeito sem confinamento; nunca permissive global nem sujeito confinado posto em permissive (BK-N143); mensagens legíveis no log de auditoria, `kern.log` ou `messages` | AppArmor: caminhos com permissões, capabilities usadas, exec, famílias de rede, sinais, montagens. SELinux: acessos por classe e permissão, uso de capability, portas por tipo | Chamadas de sistema (este nível não gera seccomp). Endereços de destino (o AppArmor não tem; o SELinux só tem tipo de porta) | Baixo; `auditallow` num domínio carregado é médio |
| **L4 · fanotify** | tracer | Kernel com fanotify habilitado, `CAP_SYS_ADMIN`; `FAN_OPEN_EXEC` a partir do 5.0 | Abertura e exec de arquivos nas montagens marcadas, com o id do processo | Rede, chamadas de sistema, capabilities, escritas que não abrem arquivo | Baixo a médio |
| **L5 · amostragem do /proc** | sensor | Nada; sempre ligado | Árvore de processos, executável e seu SHA-256, uid, capabilities mantidas (`CapEff`, `CapPrm`, `CapBnd`), estado de `NoNewPrivs` e `Seccomp`, cgroup e unit, sockets em escuta, conexões do host (BK-N101), montagens | Tudo o que durar menos que o intervalo de amostragem; acesso a arquivo; chamadas de sistema; quais capabilities mantidas são **usadas**; de qual processo é o socket de outro usuário | Muito baixo |
| **L6 · ptrace** | tracer | `CAP_SYS_PTRACE`, Yama `ptrace_scope` abaixo de 3, opt-in explícito do operador a cada execução | A sequência exata de chamadas de **um** worker rastreado | Tudo fora desse worker e dessa janela de tempo | Alto: costuma deixar código com muitas chamadas de sistema várias vezes mais lento; o worker fica parado enquanto o tracer trata cada chamada |

BK-N130. Os níveis, o que exigem e o que cada um perde são os da tabela acima. Nível não detectado como funcionando não é usado, e um rascunho nunca afirma uma categoria que seus níveis não conseguiram ver (BK-N164).

BK-N131. O sensor usa só L1t, L2, L3 e L5, com sua conta sem privilégio (BK-N21 do sensor). L1, L4 e L6 existem só no `possessio-tracer`. O tracer é opcional; sem ele, o sensor ainda aprende pelos outros níveis.

BK-N132. **Preferência.** L1 quando funciona; senão L1t, se houver; senão L2 e L3 juntos com L5; L4 acrescenta evidência de arquivo onde L2 sairia caro. L6 é o **último recurso**: só quando nenhum outro nível dá o conjunto de chamadas e o operador quer um rascunho de seccomp, só num worker de um pool (nunca o processo mestre, nunca o PID 1), com janela de tempo (padrão 1 h, máximo 24 h), e para sozinho ao fim da janela ou quando o orçamento de latência do worker (padrão: p99 medido antes + 50 %) estourar.

BK-N133. O tracer **se desliga de forma limpa** quando para ou cai: nunca usa `PTRACE_O_EXITKILL`, usa `PTRACE_SEIZE`, e um supervisor no serviço do tracer solta os processos ainda rastreados ao reiniciar. Programas eBPF não ficam fixados em lugar nenhum; somem junto com o processo do tracer.

BK-N134. **Windows** fica fora da primeira versão. AppLocker ou WDAC em modo de auditoria, Windows Firewall por programa e ETW são os níveis candidatos de uma versão posterior; no Windows o sensor continua fazendo o que o sensor.pt-BR.md diz.

### 4.1 Regras de auditoria

BK-N135. As regras de auditoria são impressas por `possessio-sensor profile audit-rules` e nunca instaladas pelo sensor (como na BK-N44). Selecionam por `uid` ou `exe` do sujeito, só as famílias de chamadas do §6, com sucesso e falha, sob uma chave (`-k possessio_profile`). Usam `-f 1` (printk na falha), nunca `-f 2` (panic); o impressor se recusa a emiti-las num host cujo modo de falha atual é 2, a não ser com `--accept-audit-panic`, e imprime backlog e limite de taxa dimensionados pela taxa de chamadas medida no host. `-S all` só sai com `--all-syscalls` e um aviso de custo.

## 5. Detecção automática (`BK-N14x`)

BK-N140. Na partida, e de novo quando mudam a versão do kernel, o estado do LSM ou a presença do tracer, o sensor roda uma **sonda** e a reporta num evento `profile_capabilities`. A sonda só lê: versão do kernel e arquitetura; `/sys/kernel/btf/vmlinux`; `/sys/kernel/security/lsm` ou os indicadores antigos (`/sys/fs/selinux/enforce`, `/sys/module/apparmor/parameters/enabled`); o rótulo LSM do sujeito em `/proc/<pid>/attr/current`; o caminho do log de auditoria e se ele é legível; a presença e a legibilidade de um export do Tetragon; `kernel.yama.ptrace_scope`; se o socket do tracer responde e quais níveis o tracer diz ter funcionando.

BK-N141. Um nível só conta como funcionando depois de uma **verificação positiva**, nunca porque um número de versão diz que sim: no L1 o tracer carrega um programa mínimo e lê um evento de volta; no L2 o sensor vê um evento com a chave da regra em até 5 min depois de as regras serem dadas como instaladas; no L3 vê uma mensagem de aprendizado do sujeito; no L4 o tracer recebe um evento numa marca de teste. Uma verificação que falha é reportada com o motivo (`no_btf`, `verifier_rejected`, `no_capability`, `audit_unreadable`, `no_rule_events`, `lsm_disabled`, `subject_enforcing`, `yama_blocks`).

BK-N142. Um nível que passa 1 h sem produzir eventos enquanto o sujeito está ativo (visto pelo L5) é um **rebaixamento**: o sensor emite `profile_level_lost` com o nível e o motivo que conseguir inferir, e o coletor marca a janela como interrompida nas categorias que aquele nível cobria (BK-N173). Nunca se presume em silêncio que um nível voltou.

BK-N143. O aprendizado nunca enfraquece o que está em vigor. Modos de aprendizado globais são detectados e alarmados, nunca recomendados: SELinux permissive no sistema inteiro (por `/sys/fs/selinux/enforce`), AppArmor desligado, `audit=0`. Um sujeito já confinado (perfil AppArmor em enforce, domínio SELinux confinado) nunca passa para complain ou permissive para aprender; aprende por `auditallow`, L1, L2 ou L4.

### 5.1 O que um host típico consegue

Pelas notas de versão dos kernels e pelos padrões das distribuições; **não verificado** em máquinas virtuais até o NT-61 rodar.

| Host | Kernel | Níveis esperados | Rascunhos com evidência suficiente |
|---|---|---|---|
| CentOS / RHEL / Oracle 6 | 2.6.32 | L2, L3 (SELinux), L5; L4 se o kernel tiver | Módulo SELinux, saída (owner match do iptables), lista de exec. Sem seccomp em monitor (não há `SECCOMP_RET_LOG`), sem systemd |
| CentOS / RHEL / Oracle 7 | 3.10 | L2, L3 (SELinux), L4, L5 | Módulo SELinux, drop-in do systemd sem `IPAddressAllow` e `SystemCallLog` (systemd 219), saída por owner match do iptables |
| Ubuntu 16.04 | 4.4 | L2, L3 (AppArmor), L4, L5 | Perfil AppArmor, parte do systemd (229), saída. Seccomp só como enforce, então não sai por padrão |
| Ubuntu 18.04 | 4.15 (GA) | L2, L3 (AppArmor), L4, L5 | Como acima, mais seccomp em modo log e `IPAddressAllow` (systemd 237) |
| RHEL / Alma / Rocky 8 | 4.18 + BTF | L1 depois do teste de carga, L2, L3, L4, L5 | Todos, inclusive seccomp e Tetragon onde ele estiver instalado |
| Ubuntu 20.04 | 5.4 GA (sem BTF); HWE 5.8+ | L2 a L5; L1 no HWE | Todos com L1; senão como no 18.04 |
| Ubuntu 22.04+, Debian 11+, RHEL 9, Amazon Linux 2 (5.10) e 2023 | 5.10+ | L1, L2 a L5 | Todos |

## 6. O que se observa e como se agrega (`BK-N15x`)

BK-N150. Um **sujeito** é a unidade que recebe um perfil: nome do serviço ou unit (ou id do contêiner), caminho e SHA-256 do executável, e uid. Os workers de um pool (filhos do php-fpm, workers do httpd) são um sujeito só. O operador confirma os sujeitos propostos pela descoberta (BK-N30); nada é observado para um sujeito que o operador não confirmou.

BK-N151. Por sujeito, as observações são **conjuntos com contadores**, nunca fluxos de eventos crus: números de chamada de sistema por arquitetura; arquivos como (caminho, acesso: leitura, escrita, criação, remoção, exec, mmap executável); exec como (executável filho, SHA-256, `argv[0]`, argumentos redigidos); rede como (família, tipo, direção, porta local em escuta, endereço e porta remotos no connect); capabilities verificadas, concedidas e negadas; sinais enviados. Cada item tem primeira vez vista, última vez, contagem, níveis que o viram e o hash do manifesto de release vigente quando foi visto pela primeira vez (BK-G50).

BK-N152. A agregação acontece antes de o dado sair de quem o produziu: nos mapas do kernel no L1, em memória nos demais, despejada a cada 5 min. Os orçamentos da BK-N22 valem para o sensor; o tracer tem os seus (memória residente abaixo de 64 MiB, no máximo 1 % de uma CPU na média de 5 min fora do L6). Eventos além do orçamento são contados como `dropped` por nível, e qualquer descarte marca aquela hora como incompleta nas categorias afetadas (BK-N173).

BK-N153. Envelopes do tipo `profile_obs` levam os deltas dos conjuntos desde o último despejo. Usam o transporte, a assinatura e a cadeia do §9 do sensor sem mudança. O tracer nunca fala com o coletor diretamente para observações.

BK-N154. **Redação.** Os argumentos de exec passam pelas regras da BK-N33, mais os valores depois de opções cujo nome contém `pass`, `pwd`, `secret`, `token`, `key`, e qualquer argumento depois de `-p` nos clientes de banco comuns. Os caminhos ficam, porque o perfil precisa deles; caminhos dentro de diretórios de dados de usuário declarados pelo operador são generalizados no próprio host para o diretório (`/var/www/uploads/*`).

## 7. Rascunhos (`BK-N16x`)

O perfilador generaliza os conjuntos (BK-N162), confere contra a lista de nunca incluir (BK-N191) e escreve, por sujeito, um **pacote** para os alvos que o host consegue rodar.

| Alvo | Variante de monitor | Variante de enforce | Pré-requisito no host | Níveis de que precisa |
|---|---|---|---|---|
| seccomp (JSON OCI e `SystemCallFilter=` do systemd) | padrão `SCMP_ACT_LOG` | padrão `SCMP_ACT_ERRNO(EPERM)`; nunca `KILL`, a não ser por escolha | `SECCOMP_RET_LOG` (kernel ≥ 4.14) para o monitor | L1 ou L6, ou L2 com `--all-syscalls`; senão só o rascunho grosso por grupos do systemd (`@system-service` menos os grupos nunca vistos) |
| Perfil AppArmor | `flags=(complain)`, automático só para sujeito sem confinamento | enforce, com `audit deny` para os itens de nunca incluir | AppArmor habilitado | L3 AppArmor, ou dados de arquivo e exec do L1, L2, L4 |
| Módulo de política SELinux (`.te`, no estilo audit2allow) | módulo `auditallow` (automático); para sujeito sem confinamento, o domínio novo em permissive (não automático, BK-N180) | domínio novo em enforcing, só com as regras `allow` observadas e revisadas | SELinux habilitado | L3 SELinux; L1 ou L2 como dica para a revisão |
| TracingPolicy do Tetragon | só ações `Post` | `Override` com erro onde o kernel permite; `Sigkill` só por escolha | Tetragon instalado | dados de exec, arquivo e rede de qualquer nível |
| Drop-in do systemd | diretivas sem modo de log são listadas, não aplicadas | `NoNewPrivileges`, `ProtectSystem=strict` com `ReadWritePaths=`, `PrivateTmp`, `ProtectHome`, `CapabilityBoundingSet`, `RestrictAddressFamilies`, `IPAddressAllow`/`Deny`, `SystemCallFilter`, `MemoryDenyWriteExecute` só se não houve JIT | systemd; cada diretiva condicionada à versão detectada | por diretiva (escritas, capabilities usadas, famílias, saída, chamadas) |
| Contêiner (`docker run`, Compose, `securityContext` do Kubernetes) | seccomp em modo log; o resto listado | `readOnlyRootFilesystem`, `capabilities: drop: [ALL]` mais as usadas, `allowPrivilegeEscalation: false`, `runAsNonRoot`, perfil seccomp | o sujeito roda em contêiner | como no systemd |
| Saída (egress) | regras `LOG` numa cadeia própria (`iptables -m owner --uid-owner`, `nft meta skuid`) | `REJECT` depois da lista permitida; `IPAddressAllow` do systemd onde houver | owner match no firewall | `connect` do L1 ou do L2; só amostras do L5 dão um rascunho marcado `low_evidence` |

BK-N160. Um pacote contém um `manifest.json` (sujeito, host, hash do manifesto de release, janela, níveis por categoria, nota de cobertura por categoria, eventos raros vistos e não vistos, itens marcados pela BK-N190..N191), um arquivo por alvo com as duas variantes, um `diff` contra o pacote anterior, e `apply.txt` e `rollback.txt` com os comandos exatos das ferramentas do host. O coletor assina o manifesto com sua chave Ed25519; cada arquivo aparece nele com seu SHA-256.

BK-N161. Os rascunhos de seccomp são **por arquitetura**: nomes e números de chamadas diferem entre amd64, i386, arm64 e armv7; a ABI x32 é negada explicitamente no amd64; em kernels i386 anteriores ao 4.3 as operações de socket passam por `socketcall`, então não sai filtro por chamada de socket ali.

BK-N162. A **generalização** é determinística e mostrada: segmentos de caminho que são números, datas, UUIDs ou hashes viram `*`; um diretório com mais de 50 filhos distintos observados vira `dir/*` (nunca `**` acima de uma raiz declarada); nunca atravessa `/etc`, `/root`, `/home`, `/proc/*/` de outros sujeitos nem as raízes de documentos para escrita em executáveis. Toda regra generalizada lista os itens observados que substituiu.

BK-N163. Rascunhos só **restringem** o que o sujeito tem hoje. Um rascunho nunca concede algo que a configuração atual nega; no SELinux isso quer dizer nenhum boolean, nenhum tipo novo em arquivo existente e nenhum `allow` que a política atual negaria, a não ser que tenha sido observado **e** revisado (BK-N191).

BK-N164. Uma categoria que os níveis não conseguiram ver fica **ausente** do rascunho, com uma nota, e nunca é preenchida por padrão. Um rascunho só do L5 não tem seção de arquivos, chamadas de sistema nem capabilities.

## 8. Caminhos raros e prontidão (`BK-N17x`)

BK-N170. **Janela.** A janela de observação padrão é de 35 dias, para que um ciclo mensal e seus vizinhos caibam nela. O operador pode aumentá-la; reduzir abaixo de 14 dias exige `--accept-short-window`, com registro.

BK-N171. **Eventos raros declarados.** O sensor lê, sem mudar nada, os agendamentos do host: crontabs (`/etc/crontab`, `/etc/cron.*`, `/var/spool/cron` onde for legível), timers do systemd, configurações do `logrotate`, e caminhos que o operador declarar (scripts de backup, rotinas de fim de mês, renovação de certificado). O operador acrescenta eventos de calendário que o host não mostra (fechamento trimestral, teste de recuperação de desastre, relatório anual). Cada um vira um evento esperado com sua próxima data. O coletor mostra, por sujeito, quais eventos esperados foram **vistos rodando** na janela e quais não foram.

BK-N172. **Caminhos de erro.** Tratamento de erro não tem agenda. O pacote traz uma **lista de exercícios** para uma cópia em homologação (reinício, deploy, backup e restauração, banco fora do ar, disco cheio, certificado de upstream vencido, rotação de log); as observações da homologação entram no perfil de produção só quando o hash do manifesto de release é o mesmo.

BK-N173. **Prontidão** de uma categoria do rascunho (chamadas de sistema, arquivos, exec, rede, capabilities) exige tudo isto: janela cumprida; todo evento raro declarado visto pelo menos uma vez com a release atual; nenhum item novo nos últimos 14 dias; nenhuma interrupção (descarte, rebaixamento, silêncio, `restart`) nos últimos 14 dias; manifesto de release sem mudança desde a coleta dos itens, ou os itens dos arquivos mudados coletados de novo. O coletor calcula a prontidão; ele nunca promove.

BK-N174. **Monitor depois de carregar.** Um rascunho em vigor na variante de monitor precisa mostrar **zero bloqueios previstos por 14 dias**, com cada evento raro declarado incluído, antes de a variante de enforce ser oferecida. Os bloqueios previstos voltam pelo L2 e pelo L3 como qualquer observação e aparecem por regra.

BK-N175. Um deploy (hash novo do manifesto de release) devolve as categorias afetadas para *coletando*. Um rascunho nunca acompanha uma release em silêncio.

## 9. Monitor automático, liberação na console, aperto antecipado (`BK-N18x`)

A regra do mantenedor (S-0031): **o monitor é automático, o enforce é decisão de uma pessoa na console web depois de um prazo mínimo, e o operador pode apertar antes no servidor.**

BK-N180. **Monitor automático.** Quando um pacote é gerado, a console manda carregar a variante de monitor, e o tracer a carrega sem esperar ninguém, **só se essa variante não puder mudar o que a aplicação tem permissão de fazer**: seccomp com `SCMP_ACT_LOG` como filtro acrescentado; perfil AppArmor `complain` para sujeito sem confinamento; módulo SELinux `auditallow`; política do Tetragon só com ações `Post`; cadeia de saída só com regras `LOG`. Qualquer outra coisa (sujeito confinado levado a um domínio novo em permissive, diretiva do systemd sem modo de log, qualquer `REJECT`) nunca é carregada automaticamente e fica na console como candidata a enforce. Sem o tracer, a console mostra os comandos de monitor para o operador rodar.

BK-N181. **O Possessio não reinicia nada.** Uma variante que só vale quando o processo inicia (seccomp pelo systemd ou pelo contêiner, drop-ins de unit) fica preparada e marcada `pending_restart`; passa a valer no próximo reinício feito pelo operador ou pela rotina do próprio host. Os 14 dias da BK-N174 começam quando o sensor a vê em vigor (BK-N182).

BK-N182. **Retorno.** O sensor lê, sem privilégio, o que está de fato em vigor: `Seccomp` e `NoNewPrivs` em `/proc/<pid>/status`, o rótulo e o modo do LSM em `/proc/<pid>/attr/current`, os drop-ins da unit e a cadeia de saída onde for legível. Reporta os hashes; o coletor compara com o pacote assinado e alarma quando não bate ou quando um modo voltou para aprendizado (ST-237, ST-240).

BK-N183. **A console.** Por sujeito e categoria: os itens observados e seus níveis, as regras generalizadas com o que substituíram, os itens marcados (BK-N190), os bloqueios previstos por regra e por dia, os eventos raros declarados vistos e não vistos, a prontidão da BK-N173 e da BK-N174 com o que falta, e os comandos exatos que o tracer vai rodar para cada variante.

BK-N184. **Prazo mínimo e liberação.** A console oferece **Aplicar enforce** para uma categoria só quando ela está pronta (BK-N173) e sua variante de monitor mostrou zero bloqueios previstos por 14 dias (BK-N174). O prazo mínimo padrão é, portanto, a janela de 35 dias mais 14 dias em monitor para a categoria mais lenta; o operador pode aumentá-lo, nunca reduzi-lo pela console. A liberação é por categoria, na ordem da BK-N187, primeiro num host do pool.

BK-N185. **Aplicar pela console** segue o protocolo do fence (fence.pt-BR.md, S-0017 variante B): comando assinado com Ed25519 que nomeia o sujeito, o hash do manifesto do pacote, a variante e a categoria; buscado pelo tracer por `GET` sobre mTLS, nunca empurrado; verificado (assinatura, host, sujeito, hash do pacote em disco, sequência); **simulado** antes (o tracer carrega as regras na forma de monitor, ou as confere com a verificação de sintaxe da própria ferramenta, e reporta o que mudaria); aplicado; e então **confirmado** na console em até 5 min, ou desfeito pelo tracer. Depois da confirmação o tracer acompanha a saúde do sujeito por 30 min (BK-N188) e desfaz sozinho se ela cair.

BK-N186. **Aperto antecipado no servidor.** Antes do prazo mínimo a console não oferece o enforce, mas o operador no host pode rodar, como root, `possessio-tracer apply --early --bundle <hash-do-manifesto> --category <c> --reason "<texto>"`. O tracer aplica só a variante de enforce de um pacote cuja assinatura do coletor ele verifica localmente, só em categorias sem item marcado e não justificado, e com a mesma simulação, acompanhamento de saúde e rollback da BK-N185 (a confirmação é o prompt do terminal do operador). A aplicação fica registrada localmente com o motivo, vai no próximo heartbeat e aparece na console como `early`, com a prontidão que faltava; o coletor levanta um alarme informativo. O comando local só aperta: nunca carrega uma variante de monitor por cima de uma de enforce e nunca descarrega um perfil, exceto pelo `rollback` da sua própria última aplicação.

BK-N187. **Ordem de enforce** sugerida por sujeito, do que menos quebra para o que mais quebra: `NoNewPrivileges` e limite de capabilities; saída; sistema de arquivos só leitura com caminhos de escrita; lista de exec; perfil LSM; chamadas de sistema por último.

BK-N188. **Saúde e rollback.** A saúde é o sinal do próprio sujeito: processo vivo e sem reiniciar em laço (L5), a fração de 5xx no log de acesso e a latência medida pelo gate nas rotas do sujeito, comparadas com os 7 dias anteriores. Uma queda além do limite configurado (padrão: fração de 5xx dobrada, ou p99 + 50 %) nos 30 min depois de uma aplicação a desfaz, registra o motivo e alarma. O `rollback.txt` fica no pacote para rollback manual; `possessio-tracer rollback` desfaz localmente a última aplicação de uma categoria, sem a console.

BK-N189. **Bloqueios em enforce** são alarmes com a regra e o item e um rollback de um clique na console. Bloqueio num evento raro declarado aumenta a prioridade do alarme. **Monitor não dura para sempre:** uma categoria pronta há 60 dias e não liberada, ou há 90 dias em monitor, levanta um alarme recorrente, como as rotas esquecidas em `monitor` (ST-10).

## 10. Confiança e envenenamento (`BK-N19x`)

BK-N190. **O aprendizado pode ser envenenado.** Um atacante ativo durante a janela põe o próprio comportamento na lista permitida. Itens vistos pela primeira vez até 24 h depois de um `web_executable_change`, de um `bypass_detected` ou de um desvio do manifesto de release no mesmo host, ou vistos numa cadeia de exec que começa no servidor web e roda um shell, são **marcados** e nunca entram num rascunho sem a justificativa registrada de um revisor.

BK-N191. **Nunca incluídos sem justificativa registrada item a item:** exec de shell ou interpretador (`sh`, `bash`, `dash`, `perl`, `python*`, `php` CLI) pelo sujeito do servidor web; chamadas `ptrace`, `process_vm_*`, `bpf`, `perf_event_open`, `mount`, `umount2`, `pivot_root`, `kexec_*`, `init_module`, `finit_module`, `delete_module`, `keyctl`, `add_key`, `userfaultfd`; capabilities `CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_PTRACE`, `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_SETUID`, `CAP_SETGID`, `CAP_NET_RAW`, `CAP_BPF`; escrita em executável numa raiz de documentos; leitura de `/etc/shadow`, de chaves privadas ou do estado do próprio sensor; escuta numa porta não declarada; saída para endereço público fora da lista de dependências do operador; no SELinux, `execmem`, `execstack`, `execheap`, `setenforce`, `load_policy`.

BK-N192. As observações são **sinais de detecção e insumo de rascunho**, como todo dado do sensor (BK-N80). Nunca mudam uma decisão do gate. O root do host pode forjá-las (BK-N81), então um rascunho é uma proposta do que a aplicação precisa, não prova de que ela está limpa.

BK-N193. O privilégio do tracer é limitado. Papel de observar: capabilities `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN` (só para fanotify e kernels abaixo do 5.8), `CAP_SYS_PTRACE` (só enquanto o L6 roda), dadas pelo gerenciador de serviços e descartadas por nível que não estiver em uso; sem socket de escuta, e a única conexão de saída é a busca de comandos da BK-N185; nenhuma escrita fora do seu diretório de estado; nenhum parser de entrada remota além do comando assinado. Os objetos eBPF são compilados no build e embutidos; nada é compilado no host. Para o papel de aplicar, ele só escreve nos caminhos e ferramentas dos alvos do pacote (`/etc/apparmor.d/possessio.*`, módulos SELinux chamados `possessio_*`, drop-ins chamados `90-possessio.conf`, cadeias `POSSESSIO-EGRESS-*`, políticas do Tetragon chamadas `possessio-*`), roda só as ferramentas do próprio host para eles (`apparmor_parser`, `semodule`, `systemctl daemon-reload`, `iptables`/`nft`, `tetra`) e nunca mexe em regra ou perfil que não criou.

## 11. Privacidade

BK-N195. Os perfis contêm caminhos, nomes de programas e endereços, que descrevem sistemas internos. Ficam no coletor da região da implantação, com a retenção da BK-N91 para observações e pela vida do sujeito para pacotes. Os argumentos de exec são redigidos no host (BK-N154). Nenhum conteúdo de arquivo, requisição ou resposta faz parte de uma observação.

## 12. Testes (`NT-*`)

Escritos antes do código. Os números NT-50 a NT-79 ficam reservados para esta especificação.

| Teste | Cenário | Esperado | Regras |
|---|---|---|---|
| NT-50 | Sonda em hosts com e sem BTF, com SELinux permissive por domínio e no sistema todo, com o log de auditoria ilegível | Níveis reportados com os motivos da BK-N141; permissive global alarmado | BK-N140, BK-N141, BK-N143 |
| NT-51 | L1 afirmado pela versão, mas o verificador recusa o programa | L1 não usado, `verifier_rejected` | BK-N141 |
| NT-52 | auditd parado durante a janela | `profile_level_lost`, categorias marcadas como interrompidas, prontidão zerada | BK-N142, BK-N173 |
| NT-53 | Impressor de regras num host com `-f 2` | Recusa sem `--accept-audit-panic`; as regras impressas nunca têm `-f 2` | BK-N135 |
| NT-54 | ptrace num worker do php-fpm; tracer morto com SIGKILL | Worker continua rodando, solto; o mestre nunca é rastreado | BK-N132, BK-N133 |
| NT-55 | Orçamento de latência do ptrace estourado | O tracer para de rastrear sozinho e registra o motivo | BK-N132 |
| NT-56 | Exec de `/usr/bin/mysqldump -pSegredo db` observado | Argumento guardado como `-p[REDACTED]` | BK-N154 |
| NT-57 | 10 000 arquivos em `/var/www/uploads/<data>/<uuid>.jpg` | Uma regra generalizada listando o que substituiu; nunca `**` acima da raiz | BK-N162 |
| NT-58 | Sujeito visto rodando `sh -c` depois de um `web_executable_change` | Item marcado; fora do rascunho até ser justificado | BK-N190, BK-N191 |
| NT-59 | Rascunho só do L5 | Sem seção de arquivos, chamadas ou capabilities; nota por categoria ausente | BK-N164 |
| NT-60 | Rascunho seccomp para amd64, i386 (kernel 4.1 e 5.10), arm64 | Nomes por arquitetura; x32 negada; sem regras de socket no i386 4.1 | BK-N161 |
| NT-61 | Os hosts do §5.1 em máquinas virtuais | Níveis detectados batem com a tabela, ou a tabela é corrigida | §5.1 |
| NT-62 | Rotina mensal no cron declarada, ainda não rodou, janela cumprida | Categoria não pronta; rotina listada como não vista | BK-N171, BK-N173 |
| NT-63 | Rascunho em monitor com um bloqueio previsto no dia 10 | Enforce não oferecido; bloqueio mostrado por regra | BK-N174 |
| NT-64 | Manifesto de release novo depois da prontidão | Categorias afetadas voltam para coletando | BK-N175 |
| NT-65 | Perfil AppArmor carregado difere do pacote assinado; modo voltou para complain | Alarmes de divergência e de rebaixamento | BK-N182 |
| NT-66 | Observações SELinux que exigiriam `allow httpd_t shadow_t:file read` e um boolean | Nunca rascunhado sem justificativa; boolean nunca | BK-N163, BK-N191 |
| NT-67 | Código-fonte do sensor | Sem caminho de aplicação: nenhuma escrita em caminhos de LSM, unit, firewall ou módulo; sem `os/exec` (o NT-42 continua verde). O tracer escreve só nos caminhos da BK-N193 | BK-N193, BK-N16 |
| NT-68 | Tracer inundado com 200 000 eventos/s | Orçamentos mantidos, `dropped` contado, hora marcada incompleta | BK-N152 |
| NT-69 | Rascunho em monitor há 91 dias | Alarme recorrente | BK-N189 |
| NT-70 | Pacote novo para um sujeito sem confinamento e para um confinado pelo SELinux | No primeiro: perfil complain e seccomp em log carregados sozinhos. No segundo: só `auditallow`; nada de domínio permissive sem uma pessoa | BK-N180, BK-N143 |
| NT-71 | Aplicar enforce clicado antes da prontidão; comando da console forjado ou de outro hash de pacote | A console não oferece; o tracer recusa o forjado | BK-N184, BK-N185 |
| NT-72 | Aplicar enforce sem confirmação em 5 min; com confirmação e 5xx dobrado no minuto 10 | Os dois desfeitos pelo tracer, com motivo | BK-N185, BK-N188 |
| NT-73 | `apply --early` com pacote assinado válido; com pacote editado em disco; com item marcado sem justificativa | O primeiro aplicado e mostrado como `early` na console; os outros recusados | BK-N186 |
| NT-74 | Variante de monitor do seccomp preparada | `pending_restart` até o sensor vê-la em vigor; nenhum reinício pelo Possessio | BK-N181 |

## 13. Perguntas em aberto

1. O carregador de eBPF no tracer: a regra de só biblioteca padrão (BK-N10) não cobre a relocação CO-RE. A S-0031 propõe uma biblioteca em Go puro, fixada e vendorizada, restrita ao tracer, e o export do Tetragon primeiro.
2. O kernel RHEL 6 que os clientes usam tem fanotify habilitado? O NT-61 responde.
3. A lista de exercícios da BK-N172 deve virar um pacote de testes executável por stack (PHP, Java, .NET no Linux)?
4. Níveis no Windows (AppLocker ou WDAC em auditoria, ETW) em qual versão?

## 14. Marco

Parte do M12, opcional, depois do piloto do sensor: primeiro L2, L3, L5 e L1t no sensor, depois o tracer com aplicação (§9), L1 e L4, e o L6 por último. Pronto quando NT-50 a NT-74 estiverem verdes e uma aplicação piloto tiver atingido a prontidão em toda categoria que seu host consegue ver e rodado em enforce por 30 dias sem bloqueio que não fosse ataque.
