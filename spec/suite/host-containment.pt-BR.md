# Contenção no servidor: saída fechada e pasta web que se cura (`BK-N200..N259`)

[English](host-containment.md) · **Português (Brasil)**

> Rascunho 0.2.0 · 2026-11-30 · implementado na branch `feat/egress-heal` (§11), NT-90..NT-98 rodados em contêineres. Decisão: [S-0037](adr/S-0037-host-containment.pt-BR.md) (aceita). Apoia-se em [sensor.pt-BR.md](sensor.pt-BR.md) (S-0016), [fence.pt-BR.md](fence.pt-BR.md) (S-0017), no perfil de hardening aprendido (S-0031, na branch dele) e no motor adaptativo de [output-ceilings.pt-BR.md](output-ceilings.pt-BR.md) (S-0034). Em caso de divergência, o inglês prevalece.

## 1. Por quê

Depois que um atacante executa código no servidor legado, a borda deixa de ver o que acontece. Duas coisas limitam o estrago de dentro do servidor sem mexer na aplicação:

- **Saída fechada.** O servidor só abre conexão para os destinos que comprovadamente usa. Um arquivo plantado não consegue chamar o atacante de volta, uma falha que faz o servidor buscar endereços não tem para onde ir, e os dados não saem por fora da borda.
- **Pasta web que se cura.** Sob ataque, o operador congela as pastas do servidor web: qualquer arquivo novo ou alterado vai para quarentena e o legítimo é restaurado, em segundos.

As duas precisam do sensor no servidor e de um componente privilegiado. As duas são opcionais, desligadas por padrão, e seguem a disciplina do fence: nenhum socket em escuta, comandos assinados e puxados, simulação antes de aplicar, desfazer quando o servidor perde contato.

## 2. Componentes

| Componente | Privilégio | Papel aqui |
| --- | --- | --- |
| `possessio-sensor` | Sem privilégio, só leitura (S-0016) | Observa as conexões de saída e as consultas de nome; mantém a linha de base de arquivos em dia. Não aplica nada e não aceita comando. |
| `possessio-fence` | Root (S-0017) | Ganha uma capacidade nova, ligada em separado: regras de `egress`. A regra de nunca ler arquivos da aplicação continua valendo. |
| `possessio-heal` | Root, novo, opcional, binário separado | Põe em quarentena e restaura arquivos nas pastas web declaradas. Mesma disciplina de comandos do fence (BK-N111..N113, BK-N121, BK-N123). Não divide processo, chave nem estado com o sensor ou com o fence. |

## 3. Aprender a saída (`BK-N20x`)

| ID | Regra |
| --- | --- |
| BK-N200 | O sensor registra cada conexão de saída do servidor: endereço e porta de destino, protocolo, o nome de que foi resolvido quando conhecido, o executável que a abriu e contagens por dia. Fonte: os coletores do perfil de hardening (S-0031) na ordem de preferência deles; onde nenhum existe, amostragem periódica da tabela de sockets, declarada como amostra e não como prova de ausência (BK-N104). |
| BK-N201 | O motor adaptativo (S-0034) roda o ciclo sobre destinos em vez de volumes: 30 dias de `collect`, depois `apply`. Não há folga em destinos; as fases só decidem quando um destino conta como aprendido. |
| BK-N202 | Um destino é `learned` quando visto em pelo menos 3 dias distintos, e `established` quando visto pela primeira vez há 30 dias ou mais e visto nos últimos 30. |
| BK-N203 | Destinos na internet são aprendidos pelo **nome** (casamento por sufixo no nome registrado que o operador confirma), não pelo endereço, porque serviços de e-mail e de nuvem trocam de endereço. Destinos internos (RFC 1918, RFC 4193, link-local) são aprendidos por endereço e porta. |
| BK-N204 | Só períodos limpos ensinam: conexões abertas enquanto o servidor tinha um alarme de integridade aberto (`web_executable_change`, `bypass_detected`, um reinício sem explicação) ficam de fora e são listadas para revisão. |
| BK-N205 | O conjunto aprendido é uma proposta até um operador assiná-lo uma vez. Depois disso, os acréscimos que as regras abaixo permitem são automáticos; a remoção de destinos velhos (não vistos há 90 dias) é automática, porque aperta. |

## 4. Política de saída (`BK-N21x`)

| Destino | Postura `normal`, depois de aprender | Postura `paranoia` |
| --- | --- | --- |
| `established` (o banco, o relay de e-mail usado há muito tempo) | Liberado | Liberado |
| `learned`, ainda não `established` | Liberado, listado na console | **Bloqueado** |
| Interno, nunca visto | Liberado, com o alarme `egress.new_internal` | **Bloqueado**, com alarme |
| Internet, nunca visto | Bloqueado | Bloqueado |
| Endereços de metadados de nuvem (169.254.169.254, fd00:ec2::254 e a lista dos provedores) | Sempre bloqueado, salvo se o operador declarar que o servidor precisa deles | Sempre bloqueado |
| Consulta de nomes a qualquer coisa que não os resolvedores configurados | Sempre bloqueado | Sempre bloqueado |

| ID | Regra |
| --- | --- |
| BK-N210 | A tabela acima é a política. A primeira proposta do mantenedor liberava a faixa interna inteira sob ataque; esta spec bloqueia destinos internos nunca vistos em `paranoia` porque o movimento lateral acontece dentro dessa faixa. A ADR registra isso como variante que o mantenedor pode reverter. |
| BK-N211 | O fence aplica a saída numa tabela ou chain própria no gancho de saída (`inet possessio_fence_egress`, `POSSESSIO-FENCE-EGRESS`, um grupo de regras de saída do `netsh`), separada das regras de entrada, de modo que remover uma nunca toca a outra. |
| BK-N212 | Destinos por nome: o próprio fence resolve os nomes permitidos, só pelos resolvedores configurados, e mantém um conjunto de endereços pelo tempo de vida das respostas (mínimo 60 s, máximo 1 h, no máximo 256 endereços por nome). Para uma regra por nome ele nunca aceita endereços vindos do sensor ou do plano de controle. |
| BK-N213 | A URL do plano de controle do próprio fence, o coletor do sensor, os resolvedores configurados e os servidores de hora ficam sempre liberados e não podem ser removidos por comando. O loopback nunca é filtrado. |
| BK-N214 | Limites de escopo: só saída; no máximo 512 destinos; nenhuma regra pode tratar das portas 22, 3389, 5985 ou 5986 na entrada (a BK-N114 continua valendo). Conexões já estabelecidas com destinos que passam a ser bloqueados são derrubadas, menos em `simulate`. |
| BK-N215 | O `simulate` lista os comandos exatos do backend e, a partir das últimas 24 h de observação, as conexões que teriam sido bloqueadas, por executável. O `apply` precisa citar o hash desse plano (BK-N115). Se a simulação mostra que um destino `established` seria bloqueado, o `apply` é recusado. |
| BK-N216 | Aplicar e confirmar (BK-N117) e desfazer por perda de contato ou URL de saúde falhando (BK-N118) valem sem mudança. A disponibilidade da aplicação do cliente ganha do bloqueio. |
| BK-N217 | As tentativas bloqueadas são contadas pelos contadores do próprio firewall e por uma regra de log com limite de taxa (no máximo 10 linhas por segundo). O sensor as envia: destino, porta, executável quando conhecido, contagem, primeira e última vez. |
| BK-N218 | Liberar um destino é afrouxar: operador identificado, motivo e, em `paranoia`, duas assinaturas. Passar o servidor para a saída de `paranoia` é uma assinatura e acompanha a postura da aplicação no bundle assinado. |
| BK-N219 | Limites declarados: um atacante com root remove a regra (o fence reaplica e reporta o desvio, BK-N120; o sensor reporta o silêncio); tráfego escondido dentro de um destino permitido (dados em e-mail pelo relay liberado, DNS pelo resolvedor liberado) passa. |

## 5. A lista boa (`BK-N22x`)

| ID | Regra |
| --- | --- |
| BK-N220 | A lista boa é a linha de base de arquivos das pastas web declaradas que o sensor já mantém (BK-N40..N43): caminho, tipo, tamanho, modo, dono, SHA-256 e a raiz Merkle. Ela fica no coletor, assinada, junto com uma cópia do conteúdo dos arquivos (a "cópia boa"), cifrada em repouso na região da instalação. |
| BK-N221 | A lista é mantida **antes** de qualquer ataque. A primeira proposta do mantenedor a tirava na hora de congelar; esta spec não faz isso, porque um arquivo plantado antes do congelamento entraria na lista como legítimo. Registrado como variante reversível na ADR. |
| BK-N222 | A lista só muda com um **aviso de publicação**: um manifesto assinado do pipeline de entrega (BK-G50) ou um operador apertando "isto foi uma publicação" na console em até 24 h da mudança, com motivo. Mudança sem aviso nunca entra na lista e continua sendo alarme, como hoje. |
| BK-N223 | As pastas que a aplicação escreve em tempo de execução (envios de usuários, sessões, cache, logs) são declaradas `mutable`. Nunca são congeladas nem restauradas. |
| BK-N224 | A cópia boa exclui arquivos acima do limite de tamanho (BK-N41) e o que o operador marcar como segredo; esses são tratados só pela conferência de hash (quarentena se diferente, sem restauração) e listados. |

## 6. Congelar e curar (`BK-N23x`, `BK-N24x`)

| ID | Regra |
| --- | --- |
| BK-N230 | "Congelar agora" só fica disponível enquanto a aplicação está em `paranoia`. É um comando assinado (BK-N112), uma assinatura por padrão, duas como opção local (BK-N113). |
| BK-N231 | Antes de congelar, a console mostra a diferença entre o servidor agora e a última lista boa: arquivos acrescentados, alterados e removidos, com os indicadores de código que casaram (BK-N53). O operador pode marcar entradas como legítimas; elas entram na lista deste congelamento com o nome do operador. |
| BK-N232 | No `apply`, o `possessio-heal` move para a quarentena todo arquivo fora da lista e restaura todo arquivo listado cujo hash difere, nas pastas web declaradas, excluindo as `mutable`. O `simulate` informa exatamente o que seria movido e restaurado, com um hash de plano que o `apply` precisa citar. |
| BK-N233 | Enquanto congelado, o `possessio-heal` repete a BK-N232 a cada evento de mudança (onde o servidor oferece esses eventos) e pelo menos a cada 10 s, e reporta cada ação. |
| BK-N234 | Enquanto congelado, as pastas `mutable` não podem executar código. O `possessio-heal` não edita a configuração do servidor web; ele confere que o servidor já nega execução ali (um arquivo de teste que o coletor pede através do gate) e, onde não nega, reporta `mutable_executable` e põe em quarentena os arquivos classificados como `executable` (BK-N50) que aparecerem ali. |
| BK-N235 | A quarentena é um diretório fora de toda pasta web, do root, modo 0700, no mesmo sistema de arquivos (um rename, nunca uma cópia entre dispositivos). Os arquivos mantêm o conteúdo e ganham um registro: caminho original, hashes, horários, dono. A quarentena nunca é esvaziada sozinha; é evidência. |
| BK-N236 | O `possessio-heal` só escreve dentro das pastas web declaradas e da própria quarentena. Recusa uma raiz que seja `/`, um diretório home ou um caminho de sistema, e nunca segue links simbólicos (restaura um link como link). Não executa nada do que restaura nem do que põe em quarentena. |
| BK-N237 | As restaurações são verificadas: depois de escrever, o arquivo tem o hash recalculado; uma diferença é reportada e tentada mais uma vez. Modo e dono vêm da lista. |
| BK-N240 | Descongelar exige duas assinaturas, como sair da `paranoia`. Sair da `paranoia` com o servidor congelado é recusado. |
| BK-N241 | Uma publicação durante o congelamento passa primeiro pelo aviso de publicação (BK-N222); a lista nova é então aplicada por um novo comando assinado. Um deploy sem aviso é desfeito, por desenho, e a console diz isso antes de o congelamento ser confirmado. |
| BK-N242 | Se o `possessio-heal` perde o plano de controle por três ciclos, mantém o congelamento (diferente do fence, uma pasta web congelada não ameaça a disponibilidade por si) e reporta no próximo contato. Um comando local de emergência (`possessio-heal thaw`, rodado pelo root) encerra o congelamento e é reportado. |
| BK-N243 | Limites declarados: só as pastas web declaradas; código que vive só na memória não é pego; um atacante com root pode parar o `possessio-heal` (o alarme de silêncio do sensor, BK-N64, é o sinal); uma aplicação congelada não pode ser atualizada sem o aviso. |

## 7. Console (`BK-N25x`)

| ID | Regra |
| --- | --- |
| BK-N250 | Por servidor protegido a console mostra: modo de saída e desde quando; cada regra em vigor com a origem (aprendida, declarada, fixa); tentativas bloqueadas com contagem, destino, executável e última vez; a situação da lista boa (último aviso de publicação, diferenças pendentes); situação do congelamento; conteúdo da quarentena. |
| BK-N251 | Toda ação de operador ali (assinar um conjunto aprendido, liberar um destino, marcar uma publicação, congelar, descongelar) é evento de auditoria para o SIEM com o operador, o motivo e o id do comando (S-0019). |

## 8. Ameaças

| ID | Ameaça | Mitigação | Regras | Residual |
| --- | --- | --- | --- | --- |
| ST-330 | Uma regra de saída corta algo vital (o banco, o provedor de identidade) e a aplicação para | Simulação contra 24 h de observação, recusa quando um destino estabelecido seria bloqueado, aplicar e confirmar, desfazer com a saúde falhando | BK-N215, BK-N216 | Médio |
| ST-331 | Um atacante já no servidor ensina o próprio destino durante o aprendizado | Períodos com alarme de integridade aberto não ensinam; o primeiro conjunto precisa de assinatura; nomes de internet confirmados pelo operador | BK-N203..N205 | Médio |
| ST-332 | Exfiltração por um destino permitido (relay de e-mail, resolvedor de DNS, o servidor do banco) | Limite declarado; resolvedores fixados; alarmes de volume cabem à borda e ao SIEM | BK-N219 | Alto (aceito) |
| ST-333 | Respostas de DNS são forjadas para pôr o endereço do atacante no conjunto de um nome permitido | O fence resolve só pelos resolvedores configurados; teto de endereços por nome; sufixo confirmado pelo operador | BK-N212 | Médio |
| ST-334 | Um painel comprometido ou uma chave de operador roubada libera um destino ou descongela o servidor | Assinaturas e limiares ficam na configuração local do servidor; duas assinaturas para afrouxar sob ataque; auditoria | BK-N113, BK-N218, BK-N240 | Médio |
| ST-335 | A lista boa ou a cópia boa é envenenada: um arquivo malicioso entra como legítimo | Lista mantida antes do ataque, muda só com aviso de publicação, diferença mostrada antes de congelar | BK-N221, BK-N222, BK-N231 | Médio |
| ST-336 | O `possessio-heal` é um processo root que escreve arquivos: um defeito nele, ou um comando forjado, planta ou destrói arquivos | Binário separado e opcional, comandos assinados, hash de plano, escreve só nas raízes declaradas, não segue links, nunca executa, parsing estrito, só biblioteca padrão | BK-N232, BK-N236 | Alto |
| ST-337 | Um deploy legítimo durante o congelamento é desfeito e a aplicação quebra | Mostrado antes de confirmar o congelamento; caminho do aviso de publicação; descongelamento local | BK-N241, BK-N242 | Médio |
| ST-338 | O atacante usa o congelamento para negar serviço: inunda a pasta web de arquivos para a cura consumir o servidor | Orçamento de trabalho por ciclo, quarentena só por rename, cota de quarentena com alarme, eventos de mudança agrupados | BK-N233, BK-N235 | Médio |
| ST-339 | A cópia boa no coletor vaza o código-fonte da aplicação e segredos embutidos | Cifrada em repouso, região da instalação, arquivos marcados como segredo excluídos, acesso auditado | BK-N220, BK-N224 | Médio |

## 9. O que não é feito aqui

- Proteger o banco de dados, ou segmentar a rede do cliente além da saída deste servidor.
- Inspecionar o conteúdo do tráfego de saída permitido.
- Curar qualquer coisa fora das pastas web declaradas; substituir um antivírus ou um agente de endpoint.
- Editar a configuração do servidor web.
- Suporte a Windows no `possessio-heal` na primeira versão (a capacidade de saída segue as plataformas do fence).

## 10. Testes de laboratório propostos

| ID | Teste | Passa quando |
| --- | --- | --- |
| NT-90 | Plantar um arquivo que conecta para um endereço de internet nunca visto | Bloqueado; a console mostra destino, executável e contagem |
| NT-91 | Simular uma política que bloquearia o banco | `apply` recusado |
| NT-92 | Em `paranoia`, conectar a um endereço interno nunca visto | Bloqueado com `egress.new_internal` |
| NT-93 | O relay de e-mail permitido troca de endereço | Continua alcançável depois da próxima resolução; um endereço fora das respostas dos resolvedores não |
| NT-94 | Congelar, depois plantar um web shell e alterar um script existente | Shell na quarentena e original restaurado em até 10 s; os dois reportados |
| NT-95 | Web shell plantado **antes** do congelamento | Aparece na diferença antes de congelar; vai para a quarentena no apply |
| NT-96 | Link simbólico plantado na pasta web apontando para fora | Posto em quarentena como link; nada fora da raiz é tocado |
| NT-97 | Deploy durante o congelamento, com e sem o aviso de publicação | Com: aplicado. Sem: desfeito e reportado |
| NT-98 | Comandos de `heal` forjados, vencidos e repetidos | Cada um recusado com o motivo |

## 11. Implementação (2026-11-30)

Implementado na branch `feat/egress-heal` em `go/sensor` (só biblioteca padrão, módulo `go 1.20`, camadas do BK-N11): `internal/outbound` e `internal/sockowner` (aprendizado), `internal/fence` (`egress.go`, `egress_backend.go`), `internal/dnsq`, `internal/signed`, `internal/heal` e `cmd/possessio-heal`; o coletor de referência serve a fila do heal e as listas boas (`-heal-dir`) e levanta os alarmes da §7. O `possessio-heal` sai só para as camadas Linux (`modern`, `legacy-linux`), como diz a §9; a capacidade de saída segue o fence (iptables, nft, netsh).

Onde esta especificação deixou uma escolha em aberto, a implementação ficou com a mais conservadora:

| Regra | Decisão |
| --- | --- |
| BK-N200 | Sem os coletores do S-0031 (não implementados), a fonte é a tabela de sockets amostrada (`/proc/net/tcp`, `/proc/net/tcp6`), só TCP, declarada como amostra. O executável só é nomeado quando o processo é legível (a própria conta do sensor; todos, para o fence, que é root); senão fica desconhecido. O sensor nunca resolve nem adivinha nomes: destinos de internet vêm na proposta com `needs_name`. |
| BK-N201, BK-N202 | Fases e estados são calculados no sensor (o motor adaptativo do S-0034 não está implementado): `collect` por 30 dias, `learned` com 3 dias distintos, `established` visto pela primeira vez há 30 dias, visto nos últimos 30 e em pelo menos 3 dias. A proposta vai no início e uma vez por dia (`egress_learned`). |
| BK-N204 | O sensor não aceita comando, então não sabe quando um alarme foi fechado: depois de um alarme de integridade que ele mesmo levanta (`web_executable_change`, `bypass_detected`), o período não é limpo por 7 dias (`alarm_open_days`, de 1 a 30). |
| BK-N205 | Toda mudança do conjunto é um comando assinado com o conjunto inteiro (postura e destinos com seus estados); nada é acrescentado no servidor sozinho. |
| BK-N203, BK-N214 | Destino exige porta; internet só por nome; interno por endereço ou prefixo de no máximo /24 (IPv4) ou /64 (IPv6); as portas 53 e 853 nunca são destino (só os resolvedores locais). |
| §4 | Metadados: 169.254.169.254, 169.254.170.2, fd00:ec2::254, 100.100.100.200 e 168.63.129.16, mais `metadata_extra`; `allow_metadata` só em `normal`. DNS sobre TLS (853) conta como consulta de nome. Respostas de conexões de entrada passam (`--ctdir REPLY`, `ct direction reply`); conexões de saída já abertas para um destino que passa a ser bloqueado são cortadas com reset. |
| BK-N212, BK-N213 | O próprio fence pergunta A (e AAAA quando filtra IPv6), por UDP com recurso a TCP, só aos resolvedores configurados. Plano de controle, coletor e URL de saúde são resolvidos no início; com egress ligado e algum deles sem resposta, o fence não sobe. Falha do resolvedor mantém o conjunto anterior por mais um tempo mínimo. |
| BK-N215, NT-91 | O `apply` é recusado quando um destino marcado `established` no conjunto assinado seria bloqueado (sem endereço dos resolvedores), e também quando a observação do próprio fence (que aprende como o sensor, como root) dá `established` a um destino que a política bloquearia. |
| BK-N217 | O log passa por uma cadeia por tipo (`block`, `meta`, `dns`, `newint`) a 1 linha por segundo, rajada 5, para as duas famílias juntas ficarem abaixo de 10 linhas por segundo; o sensor lê as linhas dos logs em `firewall_logs` e manda `egress_blocked` com a conta (`--log-uid`, `flags skuid`). Os contadores são os do próprio firewall. |
| BK-N218 | Afrouxar (liberar um destino que não estava liberado, ou sair de `paranoia` para `normal`) exige motivo e `required_loosen` assinaturas (2 por padrão) quando a postura ativa ou a nova é `paranoia`; tirar o egress em `paranoia` também. Com uma só chave de operador o servidor aperta mas não afrouxa em `paranoia`; o `clear` continua local. |
| BK-N211 | iptables: a cadeia nova é montada como `POSSESSIO-FENCE-EGRESS-NEW`, recebe o salto primeiro, o salto antigo sai e ela é renomeada: o servidor nunca fica sem política durante a troca. nft: a tabela é trocada numa transação só. netsh: regras de bloqueio só por endereço (no Windows o bloqueio vence a liberação); as portas dos destinos liberados não são impostas ali. |
| BK-N220 | A cópia boa fica no servidor, no diretório de estado do heal (só root), por SHA-256, conferida a cada restauração; a lista é servida pelo coletor (`/v1/heal/lists/<sha256>`) e conferida contra o hash assinado. A cópia cifrada no coletor do BK-N220, e as mitigações da ST-339 lá, ficam pendentes. |
| BK-N222, BK-N241 | O aviso de release é um comando assinado que nomeia o hash da lista e a origem (`pipeline` ou `operator`), com motivo. A cópia boa vem dos arquivos do disco que batem com a lista; durante um congelamento o ciclo desfaz o deploy antes de o aviso ser lido, então o aviso também pega da quarentena o conteúdo com o hash listado. A janela de 24 h do aviso do operador não é conferida no servidor. |
| BK-N230, BK-N240 | O heal não lê a postura da aplicação: o freeze e a simulação dele precisam dizer `posture: paranoia` no corpo assinado. Recusar a saída de `paranoia` com a pasta congelada é do plano de controle e fica pendente lá. O heal exige duas chaves de operador e `required_thaw` de pelo menos 2. |
| BK-N233 | Varredura a cada `cycle_seconds` (de 1 a 10, padrão 10); eventos de mudança (inotify) não são usados. Hashes são reaproveitados enquanto dispositivo, inode, tamanho, mtime e ctime não mudam. |
| BK-N234 | A sonda pelo gate não está implementada; o operador declara `mutable_executable` por raiz, e executáveis que aparecem numa pasta mutável vão então para a quarentena. |
| BK-N235, BK-N236 | A quarentena é criada 0700, do root, recusada em outro sistema de arquivos; todo caminho é alcançado a partir de `/` com `openat` e `O_NOFOLLOW`, então um link ou um diretório trocado nunca desvia uma escrita; as raízes precisam ser o caminho real. ST-338: no máximo `max_actions` ações por ciclo (padrão 1000) e um alarme a cada `quarantine_quota_files` movimentos (padrão 1000). |

Não rodou num sistema real: os backends de saída `nft` e `netsh`, o `ip6tables` (o kernel do contêiner não tem a tabela filter do IPv6), kernels legados reais (2.6.32), Windows. A página da console da §7 não foi feita; as linhas JSON do coletor levam os campos dela.

### 11.1 Resultados (2026-11-30)

| Teste | Resultado |
| --- | --- |
| Testes de unidade, do agente, das CLIs e da bateria (`BAT-CON-01..05`) com Go 1.27.4 e `-race`, 1.23.12 e 1.20.14; `go vet` para Linux (amd64, 386, arm64, arm) e Windows | verde |
| NT-90..NT-93 (`test/egress.sh`): fence `legacy-linux` em `centos:6` com `NET_ADMIN`, `iptables` 1.4.7 real do pacote do Oracle Linux 6 (assinatura conferida, arquivos montados só leitura), coletor de referência, resolvedor de laboratório. A simulação listou a conexão aberta para o endereço do atacante com o executável; depois do apply o banco (established), o relay (por nome) e um interno nunca visto (normal) responderam, o endereço do atacante e o de metadados foram recusados, a conexão aberta antes do apply caiu, respostas de entrada passaram, uma consulta a resolvedor estranho foi descartada, cada cadeia de log contou; NT-91 recusado; `paranoia` bloqueou o relay só aprendido e o movimento lateral e manteve o banco; sair dela exigiu duas assinaturas e motivo; um salto apagado voltou como desvio; o relay trocou de endereço dentro de um TTL e o endereço antigo foi recusado; `paranoia` sem confirm voltou para o `normal` confirmado; `clear` com o processo rodando tirou tudo uma vez | ver o README |
| NT-94..NT-98 (`test/heal.sh`): heal `legacy-linux` como root em `centos:6`, coletor de referência com `-heal-dir`, raiz web da conta do servidor web; testes do `LinuxFS` como root na mesma imagem (link no lugar de um diretório de fora, escrita por link, raiz alcançada por link, conteúdo que não bate com o hash, busca na quarentena) | verde (a primeira rodada achou o defeito do NT-97 corrigido em `ec7b80f`) |
