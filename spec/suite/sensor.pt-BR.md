# `possessio-sensor`: sensor de host só leitura para servidores legados

[English](sensor.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-28 · decisão [S-0016](adr/S-0016-sensor.pt-BR.md) (**aceita** em 2026-11-28: modo B por padrão, com virada automática e registrada para o modo A). Linguagem e camadas de build seguem o ADR de linguagem (S-0015, aceito em 2026-11-28 com a variante A, §4): Go, estático, só biblioteca padrão, um código-fonte e três camadas de build. Uma primeira implementação está em `go/sensor`, na branch `feat/sensor`. Em caso de divergência, vale o inglês.

## 1. Por quê

O gate vê requisições. Ele não vê os arquivos e logs do servidor legado atrás dele. O guard precisa deles para vincular contratos ao que está de fato implantado (BK-G50, BK-G53), e a própria revisão do guard achou uma contradição no conceito de origem: "sem agente" e "aprender com hashes de arquivos" não valem ao mesmo tempo (guard.pt-BR.md §2). Esta especificação resolve isso: a suíte continua sem agente no caminho da requisição, e um **sensor separado, opcional e só leitura** roda no host legado.

O `possessio-sensor` é o único componente do Possessio que roda no servidor existente do cliente, fora do ambiente endurecido da S-0011. Esse host pode ser antigo (CentOS 6, Ubuntu 12.04, Windows Server 2008 R2), sem correções e administrado por pessoas de fora do projeto. Todas as regras abaixo decorrem disso.

Ele faz quatro coisas:

1. **Integra** com o servidor que já existe: descobre raízes de documentos e arquivos de log do servidor web a partir da configuração dele, só lendo, e propõe ao operador.
2. **Coleta logs**: acompanha arquivos, sobrevive à rotação, remove segredos e envia as linhas.
3. **Monitoramento de integridade de arquivos (FIM)**: calcula hash e acompanha os arquivos das raízes configuradas.
4. **Avalia o código do servidor web** para o guard: classifica os arquivos que o servidor web executa, mapeia-os para rotas em stacks roteadas por arquivo e reporta executáveis novos ou alterados. Os indicadores de conteúdo rodam **no host por padrão (modo B)**, dentro de um orçamento, e o sensor vira sozinho, com registro, para o **modo A** (análise no coletor) por incompatibilidade, consumo de recursos ou outro risco detectado (BK-N54..N58).

## 2. Meta de cobertura: pelo menos 70 % dos SOs de servidor

O mantenedor pediu pelo menos 70 % do mercado de sistemas operacionais de servidor, incluindo hosts antigos como CentOS 6 (kernel 2.6.32, glibc 2.12) e Ubuntu 12.04 (kernel 3.2, glibc 2.15).

### 2.1 Fontes (lidas em 2026-11-28)

| Fonte | O que mede | Números | Uso |
|---|---|---|---|
| [W3Techs, sistemas operacionais](https://w3techs.com/technologies/overview/operating_system) (2026-11-27) | SO de sites públicos, quando o SO é conhecido | Unix 92,3 %, Windows 7,9 % | **Principal** |
| [W3Techs, Linux](https://w3techs.com/technologies/details/os-linux) (2026-11-28) | Participação do Linux e divisão por distribuição | Linux 64,6 % de todos os sites com SO conhecido. Dos sites Linux: Ubuntu 15,3 %, Debian 5,2 %, CentOS 1,0 %, AlmaLinux 0,3 %, Amazon Linux 0,2 %, Rocky 0,2 %, Red Hat 0,1 %, CloudLinux 0,1 %, distribuição desconhecida 77,7 % | Só a divisão por distribuição |
| [StatCounter, "server"](https://gs.statcounter.com/os-market-share/server/worldwide) (set/2026) | Lista Android, iOS e sistemas de desktop no topo | — | **Rejeitada**: não são dados de servidor |
| [IDC server tracker 4T25](https://www.idc.com/resource-center/press-releases/4q25servertracker/) (2026-03-12) | Receita por fabricante | Sem números de SO | Não utilizável |

Limites, ditos com clareza: a W3Techs mede **sites públicos**, não servidores internos, e não dá divisão por versão. Não foi encontrada fonte gratuita e datada da base instalada de servidores corporativos por versão de SO. Relatórios pagos (IDC, Gartner) não foram lidos.

### 2.2 Por que a meta se sustenta mesmo assim

O conjunto suportado não depende da distribuição nem da versão, só de um piso de kernel e um piso de Windows:

| Família | Suportado | Camada (§4) |
|---|---|---|
| Linux, qualquer distribuição, kernel ≥ 3.2 (Ubuntu 12.04 em diante, Debian 7 em diante, RHEL/CentOS/Alma/Rocky/Oracle 7 em diante, SLES 12 em diante, Amazon Linux, Fedora, openSUSE, Alpine) em amd64, 386, arm64 e armv7 | sim | `modern` |
| Linux kernel 2.6.32 a 3.1 (RHEL/CentOS/Oracle 6, Debian 6, SLES 11 SP1 a SP4) em x86-64 e 386 | sim | `legacy-linux` |
| Windows Server 2016, 2019, 2022, 2025 em amd64 | sim | `modern` |
| Windows Server 2008 R2, 2012, 2012 R2 em amd64 | sim | `legacy-windows` |
| Linux anterior ao 2.6.32 (RHEL/CentOS 5, SLES 11 GA), Windows Server 2003 e 2008 (não R2), AIX, Solaris, HP-UX, z/OS | não | alternativa sem agente (§13) |
| FreeBSD 13 em diante | fora da meta; o Go compila, sem teste | — |

**Número conservador.** Contando só o que a W3Techs identifica como Linux mais Windows, as famílias suportadas somam **64,6 % + 7,9 % = 72,5 %** dos sites com SO conhecido, todas as versões incluídas, exceto as abaixo dos pisos. Os 27,7 % de "Unix" que a W3Techs não identifica como Linux contam como não suportados, embora a maior parte provavelmente também seja Linux; o número real tende a ser maior. Os hosts abaixo dos pisos não são medidos por nenhuma fonte que lemos e são supostos pequenos.

**Sem as camadas legadas** as mesmas famílias continuam cobertas a partir do kernel 3.2 e do Windows Server 2016, o que inclui o Ubuntu 12.04. As camadas legadas existem porque o mantenedor citou o CentOS 6 explicitamente, não porque os 70 % precisem delas.

BK-N1. A afirmação de cobertura cita a fonte e a data, e é recalculada a cada release com os números da época. Afirmação sem fonte datada não é publicada.

## 3. Arquitetura

```mermaid
flowchart LR
    subgraph host["Host legado (TB10, não endurecido)"]
        ws["Servidor web<br/>nginx, Apache, IIS, Tomcat"] --- files[("Raízes de documentos<br/>e logs")]
        s["possessio-sensor<br/>só leitura, sem privilégio,<br/>orçamentos, spool"]
        files -. "leitura" .-> s
    end
    s -- "só mTLS de saída,<br/>envelopes assinados e encadeados" --> col
    subgraph sup["Host suportado (endurecido, S-0011)"]
        col["Coletor<br/>verificação da cadeia, alarme de silêncio,<br/>avaliação do código"]
        col --> guard["possessio-guard<br/>propostas (BK-G53)"]
        col --> siem[("SIEM / auditoria")]
    end
    upd["Canal de release assinado<br/>(S-0012)"] -. "pull" .-> s
```

O sensor nunca escuta em socket, nunca recebe comandos e nunca altera o host. O coletor é o único par com quem ele fala, além do canal de atualização que ele consulta.

## 4. Plataformas e camadas de build (`BK-N1x`)

| ID | Regra |
|---|---|
| BK-N10 | Um código-fonte em Go, só biblioteca padrão, `CGO_ENABLED=0`, compilado com `-trimpath`. O `go.mod` declara `go 1.20`, e o código não usa API da biblioteca padrão posterior ao Go 1.20, então compila com o toolchain de cada camada. O CI compila com os três toolchains a cada mudança. |
| BK-N11 | Camadas: `modern` (Go atual, atualizado a cada release do Go; Linux kernel ≥ 3.2, Windows Server ≥ 2016); `legacy-linux` (último Go com suporte ao kernel 2.6.32, hoje 1.23.x); `legacy-windows` (último Go com suporte ao Windows Server 2008 R2 e 2012, hoje 1.20.x). A camada vai embutida no binário e é reportada em todo heartbeat. |
| BK-N12 | O instalador e o próprio sensor escolhem a camada pela versão do kernel ou pelo build do Windows. Um binário legado se recusa a iniciar num host onde o `modern` roda (`tier_mismatch`). Um binário `modern` se recusa a iniciar num kernel abaixo do 3.2 ou num Windows abaixo do 2016. |
| BK-N13 | As camadas legadas são de melhor esforço: só coletam, calculam hash e enviam; falam só com um coletor fixado por chave (BK-N62); o `doctor` lista cada host legado com dono e validade, como as outras exceções da suíte. A cada release o `govulncheck` roda contra cada biblioteca padrão congelada e os avisos alcançáveis são publicados com a release. |
| BK-N14 | Nunca se exige eBPF, Tetragon, módulo de kernel, `LD_PRELOAD`, `ptrace` ou gancho no servidor web. Eventos de mudança, onde o host os oferece (`inotify`, `fanotify`, `ReadDirectoryChangesW` no Windows), são dicas que antecipam a nova varredura de um caminho; a varredura completa periódica é a fonte da verdade.  O perfil de hardening aprendido ([sensor-profile.pt-BR.md](sensor-profile.pt-BR.md), S-0031) usa eBPF, fanotify e `ptrace` só pelo `possessio-tracer`, separado e opcional; o sensor continua sem exigir nenhum deles. |
| BK-N15 | **CPUs** (S-0026). `modern`: linux/amd64, linux/386, linux/arm64, linux/arm v7 (hard float), windows/amd64. `legacy-linux`: amd64 e 386. `legacy-windows`: amd64. A toolchain do `modern` é o piso da CI (hoje Go 1.27.4). |
| BK-N16 | **Autocontido.** Cada binário é um executável estático, sem interpretador, sem biblioteca compartilhada exigida e sem runtime; roda num sistema de arquivos vazio. O sensor nunca inicia outro programa (sem `os/exec`, cgo ou plugin). O fence inicia só a ferramenta de firewall do host (`nft`, `iptables`/`ip6tables` em `/usr/sbin` ou `/sbin`, `netsh`) e se recusa a iniciar num host sem ela. Os scripts de instalação usam só `/bin/sh` e o `useradd` do sistema base ou o `adduser` do BusyBox; nenhum pacote declara dependência. |
| BK-N17 | **Pacotes.** Para toda CPU Linux `modern`: `deb`, `rpm`, `apk` e `tar.gz`; para `legacy-linux`: um `rpm` `el6` e um `tar.gz`. Gerados pelo `possessio-pkg` (só biblioteca padrão, determinísticos a partir do `SOURCE_DATE_EPOCH`), instalam o binário em `/usr/bin` (sensor) ou `/usr/sbin` (fence) com serviços systemd, SysV e OpenRC, criam o usuário sem privilégio e um diretório de estado `0700` pelo script de instalação (não como entrada do pacote, que o apk e o rpm voltariam para root), e não iniciam nada. Remover o fence apaga as regras dele antes. |
| BK-N18 | **Matriz.** Cada versão roda NT-44 e NT-45 nas distribuições e CPUs de `go/sensor/test/distros.txt` (hoje 47 contêineres limpos: Oracle Linux 6 a 9, CentOS 6 e 7, RHEL 8 e 9 UBI, Rocky e Alma 8 e 9, Fedora 41, Amazon Linux 2018.03, 2 e 2023, openSUSE Leap 15.6, Ubuntu 12.04 a 24.04, Debian 7 a 12, Alpine 3.12 a 3.20, BusyBox; 386, arm64 e armv7 num subconjunto). Uma distribuição fora da lista é suportada quando o kernel dela cumpre a BK-N11; a lista é o que é testado. |

## 5. Nunca prejudicar o host (`BK-N2x`)

| ID | Regra |
|---|---|
| BK-N20 | **Só leitura.** O sensor abre os arquivos monitorados só para leitura, não os trava, não altera seus horários de acesso onde a plataforma permite evitar, e escreve só dentro do próprio diretório de estado (offsets, cache da última varredura, spool, atualização preparada). |
| BK-N21 | **Menor privilégio.** Roda numa conta dedicada sem privilégio. O acesso de leitura vem de grupo ou ACL definidos pelo operador (por exemplo o grupo `adm` para logs, `log_group` no `auditd.conf` para o log de auditoria). Nunca exige root nem Administrador. Um caminho que ele não consegue ler é reportado como `unreadable`, nunca escalado. |
| BK-N22 | **Orçamentos.** Padrões: leitura de disco 4 MiB/s, no máximo um arquivo aberto para hash por vez, memória residente abaixo de 64 MiB, spool de 256 MiB. Menor prioridade de CPU e de E/S que a plataforma oferecer (`nice 19`, classe de E/S idle, modo below-normal e background no Windows). Cada orçamento só pode ser configurado para baixo sem o `--allow-higher-budget` explícito do operador. |
| BK-N23 | **Nunca bloquear, nunca propagar falha.** Toda falha dentro do sensor (arquivo ilegível, spool cheio, coletor inalcançável, configuração ruim depois do início) é local: é contada, reportada quando possível, e o sensor segue com o que ainda funciona ou sai de forma limpa. Nada no caminho do servidor web espera pelo sensor. |
| BK-N24 | **Spool limitado.** Com o spool cheio, os envelopes mais antigos são descartados e um contador `dropped` sobe; o próximo heartbeat leva o contador e o coletor gera um alarme de lacuna (BK-N63). |
| BK-N25 | **Nada de entrada.** Nenhum socket em escuta, nenhum canal de comando remoto, nenhuma execução de shell. Comandos remotos só existem no `possessio-fence`, separado (S-0017), nunca no sensor. A configuração é um arquivo local de um administrador; o SHA-256 dela vai em todo heartbeat, para que uma mudança fique visível de fora. |

## 6. Integração e coleta de logs (`BK-N3x`)

| ID | Regra |
|---|---|
| BK-N30 | A descoberta lê a configuração do nginx (`root`, `access_log`, `error_log`, `include`), do Apache httpd (`DocumentRoot`, `CustomLog`, `ErrorLog`, `Include`), do Tomcat (`appBase`) e do IIS (caminhos físicos e diretório de logs no `applicationHost.config`). Ela propõe raízes e logs; nunca edita a configuração do servidor e não passa a monitorar nada que o operador não confirmou na configuração do próprio sensor. |
| BK-N31 | A leitura guarda um offset por arquivo com a identidade dele (device e inode, ou file id no Windows). Uma identidade nova no mesmo caminho é rotação: o arquivo antigo é lido até o fim, depois o novo desde o começo. Tamanho menor que o offset é truncamento: a leitura recomeça do 0 e um evento `truncated` é emitido. Log sem offset salvo (primeira partida, ou log recém-incluído na configuração) começa do fim: o passado dele não sai nem vira evento; log que só aparece depois da partida é lido desde o começo. |
| BK-N32 | Linha com mais de 16 KiB é cortada e marcada `truncated_line`. Linhas são enviadas pelo menos uma vez, com o offset no arquivo, para que o coletor remova duplicatas. Uma leitura de log pega no máximo 4 MiB e 8192 linhas; um flood escrito entre duas leituras é lido nas seguintes, em ordem, sem pular nada, e o arquivo rotacionado é terminado antes de ler o novo. |
| BK-N33 | Antes de sair do host a linha passa por redação: valores de `Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `DPoP` e cabeçalhos parecidos; parâmetros de query e formulário cujos nomes contêm `pass`, `pwd`, `secret`, `token`, `key`, `session`, `auth`, `code`; strings com forma de JWT; sequências de 13 a 19 dígitos que passam no Luhn (cartões); padrões de CPF. A redação troca o valor por `[REDACTED]` e mantém o nome. |
| BK-N34 | Leitores de Windows Event Log e `journald` ficam fora da primeira release; os arquivos deles e os logs W3C do IIS são lidos como arquivos. |

## 7. Integridade de arquivos (`BK-N4x`)

| ID | Regra |
|---|---|
| BK-N40 | Uma varredura completa de cada raiz configurada roda no início e periodicamente (padrão 1 h), dentro dos orçamentos da BK-N22. Cada entrada registra o caminho relativo à raiz, tipo, tamanho, bits de permissão, ids de dono e grupo onde a plataforma os tem, horário de modificação e SHA-256 do conteúdo para arquivos regulares. |
| BK-N41 | Links simbólicos são registrados com o destino e **não são seguidos**. Arquivos de dispositivo, sockets e pipes são registrados só pelo tipo. Arquivos acima do limite (padrão 64 MiB) são registrados com `skipped: too_large`, nunca com hash parcial. Arquivos ilegíveis são registrados como `unreadable`. |
| BK-N42 | O resultado da varredura tem uma raiz Merkle: SHA-256 sobre as entradas ordenadas por caminho, cada folha com hash de uma codificação canônica da entrada. Árvores iguais dão raízes iguais em qualquer plataforma. |
| BK-N43 | A diferença entre duas varreduras reporta `added`, `removed`, `modified` (conteúdo) e `metadata` (modo, dono, tipo, destino de link) por caminho. A linha de base contra a qual as mudanças são julgadas fica no **coletor**; o host guarda só a última varredura para calcular deltas, então um atacante local que a reescreva não muda nada em que o coletor confie. |
| BK-N44 | Quem alterou um arquivo vem da trilha de auditoria do próprio host onde ela existe (regras de watch do `auditd`, auditoria de acesso a objetos do Windows), enviada como log; o sensor não instala regras de auditoria, ele imprime as regras para o operador. |

## 8. Avaliação do código do servidor web (`BK-N5x`, modos B e A)

| ID | Regra |
|---|---|
| BK-N50 | Nos dois modos o host primeiro classifica por metadados: cada arquivo numa raiz de documentos é classificado como `executable` quando o servidor web o executa pela extensão (`.php`, `.phtml`, `.php3`..`.php8`, `.phar`, `.asp`, `.aspx`, `.ashx`, `.asmx`, `.jsp`, `.jspx`, `.cgi`, `.pl`, `.py`, `.cfm`, `.shtml`) ou como `static`. Um `executable` novo ou alterado numa raiz de documentos é um evento `web_executable_change` de alta prioridade. |
| BK-N51 | Em stacks roteadas por arquivo (PHP, ASP clássico, ASP.NET Web Forms, JSP) o sensor mapeia cada executável para o caminho de URL (caminho relativo à raiz; `index.*` e `default.*` também mapeiam para o diretório). O mapa vai com a varredura e alimenta o guard como **propostas** para a BK-G53: rotas candidatas e uma dica de "conjunto de rotas completo". Ele nunca afrouxa um contrato sozinho. |
| BK-N52 | Conteúdo de arquivo só sai do host quando o operador liga `upload_executables` para uma raiz, só para arquivos `executable` adicionados ou alterados, até 1 MiB cada. Desligado por padrão: código-fonte costuma conter credenciais. |
| BK-N53 | O coletor avalia o conteúdo enviado e os metadados: arquivos ausentes do manifesto de release assinado (BK-G50) são **desvio**; indicadores determinísticos (avaliação dinâmica de entrada decodificada, literais codificados muito longos, chamadas da família `system`/`exec` alimentadas por variáveis da requisição, marcas conhecidas de web shell) geram suspeita de web shell com os nomes das regras. Indicadores são sinais para um humano ou para uma proposta, nunca um veredito que muda uma decisão do gate. Conteúdo vindo do host é entrada não confiável para qualquer rascunho por IA (BK-G80). |
| BK-N54 | **Modos de análise.** Modo **B** (`host`, o padrão): o sensor também roda no host os indicadores determinísticos da BK-N53, só sobre arquivos `executable` adicionados ou alterados, e envia os nomes das regras que casaram, nunca o conteúdo (o conteúdo continua dependendo da BK-N52). Modo **A** (`collector`): só metadados no host, como nas BK-N50 a BK-N52; os indicadores rodam no coletor. As regras vêm compiladas no binário e só mudam com uma atualização assinada (BK-N70), então não há canal de regras separado para atacar. |
| BK-N55 | **Orçamento da análise no host.** No modo B cada ciclo avalia no máximo 200 arquivos e 16 MiB, cada arquivo com até 1 MiB lido pelo orçamento de leitura da BK-N22, com limite de 250 ms por arquivo e 5 s por ciclo. Arquivos além do limite do ciclo esperam o próximo; um arquivo acima do limite de tamanho é reportado `not_evaluated: too_large`. |
| BK-N56 | **Virada automática para A.** O sensor sai do modo B e vai para o modo A sozinho, sem esperar ninguém, quando qualquer um destes vale: **incompatibilidade** (camada legada, BK-N13; falha do analisador ou panic recuperado); **consumo de recursos** (um limite de tempo da BK-N55 estourado, ou heap acima de 48 MiB depois de uma avaliação); **outro risco** (carga média do host acima de duas vezes o número de CPUs, onde a plataforma informa; o coletor ou o operador pedindo A na configuração). A avaliação já feita no ciclo é mantida; nada é refeito em B. |
| BK-N57 | **Toda virada é registrada.** Uma virada emite o evento `analysis_mode_change` com o modo anterior, o novo, o motivo (`legacy_tier`, `analyzer_error`, `time_budget`, `memory_budget`, `host_load`, `configured`) e o valor medido; é persistida no diretório de estado e todo heartbeat leva o modo atual e o motivo. O coletor gera alarme a cada virada, então forçar o A para cegar a análise no host fica visível (ST-90). |
| BK-N58 | **Sem volta automática para B.** Depois de uma virada o sensor fica em A até mudar a versão do binário ou o hash da configuração; então tenta B mais uma vez. Uma virada nunca muda o que o sensor envia: conteúdo continua só saindo do host pela BK-N52. |

## 8.1 Detecção de bypass do gate (`BK-N10x`)

Quem fala com a aplicação no host legado sem passar pelo gate pula toda a proteção da suíte. O sensor detecta isso, só lendo e sem root, em todas as camadas.

| ID | Regra |
|---|---|
| BK-N100 | O operador declara as portas da aplicação (`bypass.ports`) e as origens que podem alcançá-las (`bypass.gate_sources`: endereços ou redes do gate, depois de qualquer NAT ou balanceador no meio), mais monitores opcionais (`bypass.monitors`, por exemplo o health check de um balanceador). Loopback conta como bypass, a menos que `bypass.allow_loopback` esteja ligado, porque um processo local também pode pular o gate. |
| BK-N101 | **Conexões.** A cada heartbeat o sensor lê as conexões TCP estabelecidas do host (`/proc/net/tcp` e `/proc/net/tcp6` no Linux, legíveis por qualquer usuário; `GetTcpTable` no Windows, IPv4 na primeira release) e reporta toda conexão cuja porta local é de aplicação e cujo endereço remoto não é permitido. Sem captura de pacotes, sem root. |
| BK-N102 | **Log de acesso.** Cada linha de log de acesso também é verificada, em memória e antes da redação: o endereço do cliente (primeiro campo dos formatos common ou combined do nginx e do Apache; `c-ip` dos logs W3C do IIS, localizado pelo cabeçalho `#Fields`) que não é origem permitida é uma requisição de bypass. Isso pega conexões curtas demais para a amostra periódica da BK-N101. |
| BK-N103 | Os achados são agregados por ciclo e por endereço remoto (contagem, primeira e última vez, porta, origem `connection` ou `access_log`), no máximo 100 endereços por envelope, e enviados como eventos `bypass_detected`. O coletor gera alarme para cada endereço novo. |
| BK-N104 | Uma amostra de conexões não prova ausência (BK-N81): o sensor só vê o que estava aberto quando olhou, e um atacante com root pode esconder sockets. O controle que fecha o bypass é a rede (BK-X10, TB5) ou a regra de firewall opcional do [fence.pt-BR.md](fence.pt-BR.md). |
| BK-N105 | O sensor nunca altera o firewall nem uma conexão. Bloquear é papel do `possessio-fence`, um componente separado, privilegiado e opcional ([fence.pt-BR.md](fence.pt-BR.md), S-0017). |
| BK-N106 | **Fluxos.** A cada varredura o sensor manda um evento `flows`: as conexões TCP estabelecidas, da mesma fonte só leitura do BK-N101, agregadas por sentido (`in` quando a porta local está escutando, lida dos mesmos arquivos; `out` caso contrário; `unknown` onde as portas em escuta não podem ser lidas), endereço local, endereço do par e porta de serviço, com contagem; loopback fica de fora; no máximo 256 fluxos. A console desenha o mapa a partir deles (S-0041, BK-CO20). `"flows": false` desliga. |

## 8.2 Atualizações do sistema do servidor legado (`BK-N27x`)

No servidor legado a suíte nunca atualiza nada: forçar atualização pode quebrar a aplicação (S-0040, variante A). O sensor diz ao operador o que falta no host, só lendo.

| ID | Regra |
|---|---|
| BK-N270 | O sensor manda um evento `os_updates` ao iniciar e depois uma vez por dia: distribuição e versão, o fim do suporte público do fornecedor (`eol`) e `supported` = `yes`, `no` (já passou), `extended` (passou, mas há listas de suporte estendido pago, como Ubuntu Pro ESM ou repositórios ELS) ou `unknown` (fora da tabela). |
| BK-N271 | Só lê arquivos. Nunca roda o gerenciador de pacotes, nunca atualiza as listas de pacotes e nunca instala, trava ou remove pacote (BK-N20). |
| BK-N272 | Debian e Ubuntu: versões instaladas em `/var/lib/dpkg/status` contra as listas de pacotes que já estão no host (`/var/lib/apt/lists/*_Packages`), na ordem de versões do dpkg; `security` conta as que estão numa lista de segurança. Alpine: `/lib/apk/db/installed` contra o `APKINDEX` em cache. RHEL e derivados: o banco do rpm não é lido sem rodar o rpm, então `pending` vale `-1` (não se sabe), com nota. Não saber nunca vira zero. |
| BK-N273 | O relato leva a idade da lista de pacotes mais nova (`lists_age_days`), no máximo 20 nomes de pacote e uma nota quando as listas faltam, estão velhas ou passam do orçamento de leitura (256 MiB). O coletor registra e levanta `os_unsupported` quando `supported` vale `no`. |
| BK-N274 | A tabela de fim de suporte fica no sensor e cobre as distribuições do BK-N18; atualizá-la é uma nova versão do sensor. |
| — | O mesmo relatório traz a versão para onde migrar e se o host está pronto para o Shirudo: BK-PB10 e BK-PB11 em [protected-base.pt-BR.md](protected-base.pt-BR.md). |

## 9. Transporte, identidade e o coletor (`BK-N6x`)

| ID | Regra |
|---|---|
| BK-N60 | Todo lote é um **envelope**: versão, id do sensor, número de sequência, SHA-256 do envelope anterior, horário, tipo (`heartbeat`, `scan`, `diff`, `log`, `event`) e payload, assinado com Ed25519 pela chave do próprio sensor. A assinatura cobre os bytes exatos enviados; nada é reserializado antes da verificação. |
| BK-N61 | A chave do sensor é criada no host no cadastro, guardada legível só pela conta do sensor, e a chave pública é registrada no coletor por um operador. Guardá-la num TPM ou no repositório de chaves do Windows é pesquisa. |
| BK-N62 | O transporte é HTTPS com TLS 1.2 ou superior, certificado de cliente da CA de **infraestrutura** da suíte (nunca uma CA de dispositivo, BK-A) e coletor fixado pelo SHA-256 da chave pública. O sensor envia `POST` a uma URL configurada e lê só a confirmação do último número de sequência. |
| BK-N63 | O coletor faz parsing estrito dos envelopes (campos desconhecidos, chaves duplicadas e dados sobrando são recusados; limite de 4 MiB) e recusa, por sensor: assinatura inválida, chave desconhecida, sequência repetida e `prev` que não confere com o envelope anterior (bifurcação). Uma sequência que pula números só é aceita com alarme `gap`, porque o spool pode ter descartado envelopes (BK-N24); a cadeia continua a partir dela, nunca em silêncio. Um envelope recusado recebe `422` com o motivo; o sensor o tira do spool e o conta como `rejected` no próximo heartbeat, para que um envelope ruim nunca trave os outros. UTF-8 inválido é recusado como chave duplicada. Repetição exata de chave é duplicata em qualquer nível; chaves que só diferem na caixa ou na dobra Unicode só são duplicata onde o objeto vira struct (o encoding/json casaria as duas com um campo), nunca num map, cujas chaves são dados, como dois caminhos de log. Os arquivos de estado do próprio sensor e os registros de quarentena são lidos com as mesmas recusas, salvo campo desconhecido, que outra versão pode ter gravado; nenhum pacote do sensor além do parser estrito decodifica JSON. |
| BK-N64 | Um heartbeat a cada 60 s leva: camada, SHA-256 do binário, SHA-256 da configuração, contadores de orçamento, envelopes descartados e recusados, caminhos ilegíveis. Cinco heartbeats perdidos geram alarme de **silêncio**. |
| BK-N65 | Um reinício do sensor que perdeu o estado começa uma cadeia nova com sequência 1 e flag `restart`; o coletor só aceita com alarme, então um atacante que apaga o estado fica visível. |

## 10. Atualização (`BK-N7x`)

| ID | Regra |
|---|---|
| BK-N70 | Atualizações seguem a S-0012. O sensor busca um manifesto assinado (chave Ed25519 do canal de release, separada das chaves de transporte e do sensor) com versão, camada, SO, arquitetura e SHA-256 do binário. |
| BK-N71 | O sensor só instala quando: a assinatura confere; camada, SO e arquitetura batem com os dele; a versão é estritamente maior que a em execução (o canal não faz rollback); e o binário baixado tem o hash do manifesto. Ele prepara o binário no diretório de estado, e o gerenciador de serviços (systemd, Upstart, SysV init, serviço do Windows) troca por rename atômico e reinicia. Qualquer falha mantém a versão em execução. |
| BK-N72 | O rollout é um canário na frota: o canal oferece uma versão primeiro a uma fração configurada dos sensores; o coletor compara heartbeats e contadores de erro com o resto antes de ampliar. Voltar a uma versão anterior é publicar uma versão nova, maior, com o código antigo. |

## 11. Confiança (`BK-N8x`)

| ID | Regra |
|---|---|
| BK-N80 | Os relatórios do sensor são **sinais de detecção**. Nenhuma decisão do gate é afrouxada por causa deles; no máximo eles abrem uma proposta ou um incidente. |
| BK-N81 | **Silêncio não é integridade.** Root ou Administrador no host pode cegar, parar ou falsificar o sensor. Um relatório limpo só prova que o sensor, como rodou, não viu nada. |
| BK-N82 | O coletor trata tudo o que vem do host como entrada não confiável: parsing estrito, limites de tamanho, nada é executado, nada é renderizado como HTML. |

## 12. Privacidade (`BK-N9x`)

| ID | Regra |
|---|---|
| BK-N90 | Nenhum corpo de requisição, nenhum corpo de resposta. Linhas de log passam por redação no host (BK-N33). O envio de código fica desligado por padrão (BK-N52). |
| BK-N91 | O coletor guarda linhas de log brutas por 30 dias por padrão, varreduras e diferenças pela vida da release, na região da implantação. |

## 13. Alternativa sem o sensor

Hosts abaixo dos pisos do §2.2, ou cujo dono recusa agente: o coletor busca arquivos e logs por SSH numa agenda (FIM por varredura), e o host encaminha `auditd` e `syslog` de forma nativa. O OpenSSH 5.3 do CentOS 6 exige algoritmos legados habilitados do lado do coletor; isso é registrado como exceção com dono e validade.

## 14. Testes (`NT-*`)

Escritos antes do código (AGENTS.md). Os testes de unidade rodam em `go/sensor`; os de plataforma rodam o binário estático em contêineres e máquinas virtuais.

| Teste | Cenário | Esperado | Regras |
|---|---|---|---|
| NT-01 | Duas varreduras da mesma árvore sem mudança | Mesma raiz Merkle; diferença vazia | BK-N40, BK-N42 |
| NT-02 | Um arquivo alterado, um adicionado, um removido, um chmod | A diferença reporta exatamente `modified`, `added`, `removed`, `metadata` | BK-N43 |
| NT-03 | Link simbólico para `/etc/shadow` dentro de uma raiz | Registrado como link com destino, não seguido, sem hash | BK-N41 |
| NT-04 | Arquivo acima do limite, arquivo ilegível | `too_large` e `unreadable`, a varredura continua | BK-N41, BK-N23 |
| NT-05 | Orçamento de leitura de 1 MiB/s sobre 3 MiB | A varredura leva pelo menos cerca de 2 s; nunca mais rápida que o orçamento | BK-N22 |
| NT-06 | Rotação de log por rename e por truncamento | Cada linha entregue uma vez, em ordem; evento `truncated` no truncamento | BK-N31 |
| NT-07 | Linha de 100 KiB | Cortada em 16 KiB e marcada | BK-N32 |
| NT-08 | Linhas com `Authorization: Bearer`, `?password=`, um JWT, um cartão válido, um CPF | Todos os valores trocados por `[REDACTED]`; nomes mantidos; texto não secreto inalterado | BK-N33 |
| NT-09 | Envelope com um byte alterado, assinado por chave desconhecida, sequência repetida, `prev` bifurcado; depois uma lacuna | Os quatro primeiros recusados com o próprio motivo; a lacuna aceita com alarme `gap` | BK-N60, BK-N63 |
| NT-10 | Envelope com chave duplicada, campo desconhecido, dados sobrando, 5 MiB | Recusado antes da verificação da assinatura | BK-N63 |
| NT-11 | Spool cheio | O mais antigo descartado, contador sobe, o mais novo mantido | BK-N24 |
| NT-12 | `shell.php` novo numa raiz de documentos | `web_executable_change`, rota `/shell.php` no mapa | BK-N50, BK-N51 |
| NT-13 | `index.php` num subdiretório | Mapeia para `/dir/index.php` e `/dir/` | BK-N51 |
| NT-14 | Indicadores do coletor numa amostra conhecida de web shell e numa página comum | Suspeita com nomes de regras na primeira; nada na segunda | BK-N53 |
| NT-15 | Manifesto de atualização: assinatura inválida, outra camada, versão menor ou igual, hash do binário diferente | Cada um recusado; versão em execução mantida | BK-N71 |
| NT-16 | Kernel `2.6.32-754.el6` com binário `modern`; `5.15` com binário `legacy-linux` | Ambos se recusam a iniciar, com o motivo | BK-N12 |
| NT-17 | Coletor com certificado cuja chave não bate com o pin | Conexão recusada, envelope fica no spool | BK-N62, BK-N23 |
| NT-18 | Configurações de nginx e Apache com includes | Raízes e logs propostos; arquivos inalterados | BK-N30 |
| NT-19 | Binário estático em contêineres `centos:6` e `ubuntu:12.04` | Roda, varre e imprime versão e camada. Contêineres usam o kernel do host, então isso só verifica a independência da biblioteca C | BK-N10 |
| NT-20 | Binário `modern` numa VM Ubuntu 12.04; `legacy-linux` numa VM CentOS 6; `legacy-windows` no Windows Server 2012 R2 | Roda uma varredura e envia a um coletor | BK-N11 |
| NT-21 | O sensor nunca escreve fora do diretório de estado durante uma execução completa | A diferença do sistema de arquivos nas raízes monitoradas é vazia | BK-N20 |
| NT-22 | Modo B com um `shell.php` novo | O evento leva `indicators: [exec_fed_by_request]` e nenhum conteúdo | BK-N54 |
| NT-23 | Modo B num binário `legacy-linux` | Começa em A com evento `analysis_mode_change`, motivo `legacy_tier` | BK-N56, BK-N57 |
| NT-24 | Analisador passa de 250 ms num arquivo; heap acima do limite; carga média acima de 2 × CPUs; panic do analisador | Cada caso vira para A com o próprio motivo, registrado uma vez, e o ciclo termina | BK-N55..N57 |
| NT-25 | 300 executáveis alterados num ciclo | 200 avaliados, o resto no ciclo seguinte; nunca mais de 16 MiB por ciclo | BK-N55 |
| NT-26 | Reinício depois de uma virada, mesmo binário e configuração; depois com configuração nova | Fica em A; depois tenta B uma vez | BK-N58 |
| NT-27 | Conexão estabelecida na porta 80 vinda de fora de `gate_sources`; uma do gate; uma de loopback | Só a primeira e a de loopback reportadas, como `bypass_detected` com origem `connection` | BK-N100, BK-N101 |
| NT-28 | Linhas de log de acesso (combined e W3C do IIS com `#Fields`) vindas do gate e de outro endereço | Só o outro endereço reportado, origem `access_log` | BK-N102 |
| NT-29 | 500 endereços distintos fazendo bypass num ciclo | Um evento a cada 100 endereços, contagens mantidas | BK-N103 |
| NT-120 | Ordem de versões do dpkg (época, til, revisão) e do apk (sufixos, -rN) | Mesma ordem do dpkg e do apk | BK-N272 |
| NT-121 | Ubuntu 16.04 com duas versões mais novas nas listas, uma da lista de segurança; o agente em três ciclos | `supported` `no`, `eol` 2021-04-30, `pending` 2, `security` 1; um evento ao iniciar e outro depois de 24 h | BK-N270, BK-N272 |
| NT-122 | Ubuntu 20.04 com listas ESM; host sem listas de pacotes | `extended`; `pending` -1 com nota, nunca 0 | BK-N270, BK-N272 |
| NT-123 | CentOS 6 sem os-release, banco rpm | `centos 6`, `eol` 2020-11-30, `pending` -1 | BK-N272 |
| NT-124 | Alpine 3.20 com APKINDEX em cache (fluxos de assinatura e de índice) | `pending` 1 (openssl) | BK-N272 |
| NT-125 | Versão suportada; foto da árvore antes e depois | `yes`, nada alterado no host | BK-N271 |
| NT-42 | Árvore de código e os dez binários (sensor e fence, linux amd64, 386, arm64, armv7, windows amd64) | Sem `os/exec`, cgo ou plugin fora do executor de firewall do fence; ELF sem interpretador nem biblioteca exigida; PE importando só DLLs do sistema | BK-N16 |
| NT-43 | Pacotes de cada CPU e formato | Nomes de arquitetura de cada formato, nenhuma dependência declarada, regiões e digests do rpm, datahash do apk, conffiles do deb, rebuild idêntico byte a byte | BK-N17 |
| NT-44 | A matriz da BK-N18 | Instalação com a ferramenta nativa, usuário sem privilégio e estado `0700`, `version`, `scan` e `run --once` como esse usuário aceitos pelo coletor (legado: recusa com `tier_mismatch` num kernel moderno), remoção | BK-N16..N18 |
| NT-45 | Os dois binários num sistema de arquivos vazio, cada CPU | `scan` e `version` rodam | BK-N16 |

## 15. Perguntas em aberto

1. O binário de Go atual funciona no kernel do RHEL 6 graças aos backports? Se sim, a `legacy-linux` pode sair (NT-20).
2. Quais versões do Windows Server a base de clientes roda de fato? A W3Techs não divide por versão.
3. A chave do sensor deve ir para um TPM onde houver (BK-N61)?
4. O coletor roda dentro do cluster do gate ou como serviço próprio? A primeira release supõe serviço próprio num host suportado.

## 16. Marco

M12, opcional, não bloqueia a 1.0: BK-N10..N91, testes NT-01..NT-29 e NT-42..NT-45 verdes, as três camadas compiladas no CI e um host piloto por camada reportando a um coletor por duas semanas sem alarme causado pelo próprio sensor.
