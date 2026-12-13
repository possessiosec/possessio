# Longevidade: a proteção rodando anos no mesmo servidor sem virar gargalo

[English](longevity.md) · **Português (Brasil)**

> Decisão: [S-0055](adr/S-0055-longevity.pt-BR.md). Continua [operations.pt-BR.md](operations.pt-BR.md) (S-0047). Código: `go/internal/rotfile`, `go/ops` (`longevity.go`, `dbmaint`, `trend`, `osinfo`), `deploy/sql/maintenance.sql`, `deploy/hardening/os-support.txt`, `deploy/container/host-prepare.sh` e a caixa Longo prazo da tela Início da console.

## 1. Por quê

O Possessio fica na frente de sistemas legados que vão continuar publicados por muitos anos, e a suíte tende a ficar anos no mesmo servidor. Nesse prazo, o que derruba um serviço raramente é um ataque. O comum é o disco enchendo devagar, uma tabela que nunca é limpa, um certificado que vence numa sexta à noite, o relógio que deriva, o sistema operacional que sai do suporte, um processo que vaza memória por meses, ou o gate travado que deixa o legado inteiro fora do ar. Como o gate é fechado por desenho (gate fora do ar significa recusar, BK-E32), cada um desses problemas vira indisponibilidade do legado. Este documento lista os problemas de longo prazo, o que já os prevenia e o que foi implantado.

## 2. Mapa: problema, o que já existia, o que foi implantado

| # | Problema de longo prazo | O que já existia | Implantado agora | Ainda falta |
|---|---|---|---|---|
| 1 | Disco cheio por logs, pcap e transações | Cotas por tipo com rotação e reserva final, trilha intocável antes de 400 dias (S-0047); `json-file` com `max-size` 10m × 5 no Docker; `-out-max-bytes` no coletor; trilha em segmentos de 64 MiB | O log de decisão e o feed de histórico do gate giram sozinhos (BK-LG02). Antes eram um arquivo único que crescia para sempre e que a cota não podia girar, porque nunca apaga o arquivo ativo. Também a projeção da data em que o disco atinge a reserva (BK-LG20) | — |
| 2 | Disco do sistema cheio pelo journal | Nada | O journal tem teto de 1 GiB, deixa 4 GiB livres e guarda no máximo 400 dias (BK-LG03) | — |
| 3 | Rotação apagando arquivo de banco | A cota de `postgres` e de `redis` existia, sem proteção | Tipos `measure_only`: medidos e com alarme, nunca girados nem usados para ceder espaço (BK-LG01). Uma cota mal configurada corromperia o banco | — |
| 4 | Inodes esgotados (disco "com espaço" que recusa arquivos) | Nada | Alarme abaixo de 10 % e de 5 % de inodes livres (BK-LG32) | — |
| 5 | Banco crescendo sem fim: uma observação de vínculo por requisição, sem limpeza | Nada (a tabela só recebia INSERT) | Manutenção diária com papel próprio `possessio_maint`, que só lê `id` e `at` e só apaga observações. Remove as com mais de 90 dias, em lotes de 5000, com `lock_timeout` e um limite de tempo por passada. Também mede cada tabela e projeta quando o banco passa da cota (BK-LG10..LG12, LG23) | A auditoria encadeada do cadastro (`possessio_audit`) cresce sem limite e não pode ser apagada sem quebrar a cadeia: falta um corte com checkpoint assinado |
| 6 | Redis inchando | `maxmemory 400mb` com `volatile-ttl`; o cache de jti grava com TTL (`SET NX PX`) | — | Alarme de memória do Redis (o agente precisaria de uma credencial de leitura do Redis) |
| 7 | Vazamento lento de memória num processo que roda meses | Limite de memória e de pids por contêiner; o OOM mata e o `restart: unless-stopped` sobe de novo | Tendência da memória disponível: alarme quando cai 20 pontos da memória total em 30 dias (BK-LG21) | Memória e descritores por contêiner (ler o cgroup de cada contêiner) |
| 8 | Latência piorando aos poucos (p99 que sobe semana a semana) | Alarmes de p99 absoluto (500 ms e 2 s, S-0047) | Comparação do p99 dos últimos 7 dias com os 30 anteriores: alarme a partir de 1,5x (BK-LG22) | — |
| 9 | Gate ou borda travados, mas vivos, derrubando o legado | Healthcheck no compose e reinício só quando o processo morre | O agente reinicia o gate ou a borda que ficam 5 minutos sem responder, pelo executor da pilha. São no máximo 3 por hora, nunca durante uma atualização e nunca a aplicação protegida; passado o limite, sai alarme crítico pedindo uma pessoa. A proteção nunca é desligada (BK-LG40, opção A) | Decisão sobre um modo de emergência com dois administradores (§4) |
| 10 | Certificado ou chave vencendo sem aviso | `pki.Inventory` com alarmes de 60, 30 e 7 dias (BK-A41..A43), mas só como biblioteca: nada o rodava na máquina | O agente roda o inventário sobre os certificados configurados, com responsável obrigatório, e avisa por e-mail e na console. Recusa um arquivo que contenha chave privada (BK-LG30) | — |
| 11 | CRL vencida (a revogação deixa de valer) | Nada no host | Alarme quando falta menos de 1 hora para a próxima atualização e crítico quando ela passou (BK-LG31) | — |
| 12 | Relógio derivando (DPoP, assinaturas e tokens começam a falhar, ou janelas se abrem) | O instalador confere o NTP só na instalação | O desvio é medido a cada rodada pelo cabeçalho `Date` das sondas: aviso a partir de 30 s e crítico a partir de 2 min (BK-LG33) | — |
| 13 | Sistema operacional saindo do suporte | O instalador recusa um sistema já vencido, mas só no dia da instalação | Mesma tabela do instalador (`os-support.txt`, conferida por teste contra o `install.sh`): aviso a 180 dias e crítico a 30 (BK-LG34) | — |
| 14 | Canal de atualização parado em silêncio (nenhuma versão nova chega por meses) | Atualização com canário e volta (S-0012, S-0047) | Alarme quando a mesma versão roda há 90 dias (BK-LG35) | — |
| 15 | Dependências com CVE ao longo dos anos | Portão de CVE na atualização (S-0012) e a lane de dependências na CI | — | — |
| 16 | Modelos aprendidos crescendo (fluxos, rotas, CSP, WAF) | `MaxKeys` no monitor de fluxo, 1000 rotas na console, história do aparelho limitada a 24 h | — | Conferir os limites da CSP adaptativa (S-0054) e dos patches virtuais |
| 17 | Chave de checkpoint da trilha usada por anos | — | — | Rotação da chave de checkpoint das trilhas |

## 3. Requisitos (`BK-LG`)

| ID | Regra |
|---|---|
| BK-LG01 | Tipos listados em `measure_only` (padrão: `postgres`, `redis`) são medidos e têm alarme de cota, mas a rotação nunca apaga arquivo deles, nem para defender a reserva final. Um tipo só medido não pode estar na ordem de cessão. |
| BK-LG02 | O log de decisão e o feed de histórico do gate giram sozinhos: por tamanho (padrão 64 MiB) ou por idade (padrão 24 h), ajustáveis por `POSSESSIO_DECISION_LOG_MAX_BYTES`/`_MAX_AGE` e `POSSESSIO_HISTORY_FEED_MAX_BYTES`/`_MAX_AGE` (0 desliga). O nome atual continua o mesmo e o antigo vira `NOME.AAAAMMDDTHHMMSS.nnnnnnnnnZ`. A rotação só acontece entre linhas, e o seguidor (`ingest.Tail`) lê o resto do arquivo antigo antes de seguir no novo. A cadeia de hash continua de um arquivo para o outro. Se a rotação falhar, a escrita continua no mesmo arquivo. |
| BK-LG03 | O preparo do host limita o journal do sistema (`SystemMaxUse=1G`, `SystemKeepFree=4G`, `MaxRetentionSec=400day`). |
| BK-LG10 | Uma vez por dia (ajustável), o agente apaga as observações de vínculo mais velhas que a retenção (padrão 90 dias, de 1 a 400), em lotes de 5000. Cada passada tem limite de tempo, `statement_timeout` de 30 s e `lock_timeout` de 2 s, para nunca segurar a tabela em que o gate escreve. O que não termina numa passada continua na seguinte. |
| BK-LG11 | A manutenção usa o papel `possessio_maint` (`deploy/sql/maintenance.sql`), que só pode ler `id` e `at` das observações e apagá-las. A auditoria encadeada, os aparelhos, as chaves usadas e os números de CRL ficam fora do alcance dele. Um teste prende a lista de permissões. |
| BK-LG12 | A passada mede cada tabela da suíte e o banco inteiro. Falha de conexão ou de remoção vira alarme e não interrompe as outras verificações. |
| BK-LG20 | O agente guarda um resumo por dia (mínimo, máximo, soma e contagem) de disco livre, memória disponível, p99 e tamanho do banco, por até 400 dias, em `trend.json` (0600). Com ao menos 7 dias, projeta em quantos dias o disco livre chega à reserva final: aviso abaixo de 30 dias e crítico abaixo de 7. |
| BK-LG21 | Com ao menos 14 dias, compara a mediana da memória disponível da primeira e da última semana dos últimos 30 dias. Queda de 20 pontos ou mais da memória total gera aviso de possível vazamento. |
| BK-LG22 | Com ao menos 14 dias, compara a mediana do p99 dos últimos 7 dias com a dos 30 anteriores. A partir de 1,5x, gera aviso de latência piorando com o tempo. |
| BK-LG23 | Projeta quando o banco passa a cota `postgres`: aviso abaixo de 60 dias e crítico abaixo de 7. |
| BK-LG30 | Certificados configurados em `longevity.watch` passam pelo inventário de vencimentos (`pki.Inventory`): aviso a 60 e 30 dias, crítico a 7 dias e depois de vencido. Cada item exige um responsável. Um arquivo com chave privada é recusado na hora, e um caminho com "key" no nome é recusado na configuração. |
| BK-LG31 | CRLs configuradas: aviso quando falta menos de 1 hora para a próxima atualização e crítico quando ela já passou. |
| BK-LG32 | Inodes livres no sistema de arquivos dos dados: aviso abaixo de 10 % e crítico abaixo de 5 % (ajustáveis). |
| BK-LG33 | O desvio do relógio é medido pelo cabeçalho `Date` das respostas das sondas, corrigido por metade da latência: aviso a partir de 30 s e crítico a partir de 2 min (ajustáveis). |
| BK-LG34 | O fim de suporte do sistema vem da mesma tabela do instalador (`deploy/hardening/os-support.txt`, igual ao `OS_TABLE` do `install.sh` por teste), lida com o `os-release` do host montado só para leitura. Aviso a 180 dias, crítico a 30 e alarme para um sistema fora da tabela. |
| BK-LG35 | A guarda de atualização guarda desde quando a versão atual roda. A partir de 90 dias (ajustável), avisa que o canal de atualização pode estar parado. |
| BK-LG40 | Uma sonda de gate ou de borda do lado em serviço pode declarar o serviço do compose que está por trás. A aplicação protegida nunca é reiniciada, e isso é recusado na configuração. Com 3 sondas seguidas falhando por 5 minutos (ajustável), sem atualização em curso, o agente pede ao executor da pilha um `restart` desse serviço (arquivo de pedido, como nas trocas de versão, BK-OP35). São no máximo 3 pedidos por hora por serviço; depois, alarme crítico até o serviço voltar a responder. Cada pedido vai para a trilha de auditoria. |
| BK-LG50 | Cada verificação acima vira alarme pelo mesmo caminho do S-0047 (e-mail com repetição, recuperação e limite por hora) e entra no relatório diário na seção "Longo prazo". |
| BK-LG51 | A tela Início da console mostra a caixa Longo prazo: vencimentos, fim do suporte do sistema, relógio, inodes, idade da versão, projeções, banco e reinícios automáticos. |

## 4. Decisão em aberto: o que fazer quando o gate cai

A opção A está implantada: o gate continua fechado por desenho, e o agente reinicia o gate ou a borda travados, com limite e alarme. A opção B, ainda não implantada e à espera do mantenedor, acrescenta um modo de emergência. Nesse modo, o tráfego vai direto ao legado, só em observação, por no máximo 4 horas, com assinatura de dois administradores e saída automática. Ele mantém o legado no ar, mas abre uma janela sem proteção.

## 5. Ameaças

| ID | Ameaça | Mitigação | Risco residual |
|---|---|---|---|
| ST-660 | O log de decisão, arquivo único, enche o disco em meses | BK-LG02, cotas (S-0047) | baixo |
| ST-661 | A rotação por cota apaga arquivo do Postgres e corrompe o cadastro | BK-LG01 | baixo |
| ST-662 | A tabela de observações cresce até esgotar o disco ou deixar as consultas lentas | BK-LG10, LG12, LG23 | baixo |
| ST-663 | O papel de manutenção é usado para apagar evidência ou o cadastro | BK-LG11 | baixo: a credencial só apaga observações; quem a tem pode apagar observações recentes, que o log de decisão e a trilha também registram |
| ST-664 | Certificado ou CRL vence sem aviso e derruba o mTLS ou a revogação | BK-LG30, LG31, LG50 | baixo: depende de configurar os arquivos em `watch` |
| ST-665 | O sistema operacional sai do suporte e fica sem correções | BK-LG34 | baixo |
| ST-666 | O relógio deriva e tokens, DPoP e assinaturas falham, ou janelas se abrem | BK-LG33 | baixo |
| ST-667 | Vazamento lento de memória ou degradação do p99 passam despercebidos até a queda | BK-LG21, LG22 | médio: a tendência é do host inteiro, não de cada contêiner |
| ST-668 | O gate travado e vivo deixa o legado fora do ar indefinidamente | BK-LG40 | baixo |
| ST-669 | Um atacante provoca travamentos para gerar reinícios em laço, ou o reinício esconde a causa | BK-LG40: no máximo 3 por hora, depois alarme crítico; nunca durante atualização; cada reinício auditado | baixo |
| ST-670 | Inodes esgotados fazem o disco recusar arquivos com espaço livre | BK-LG32 | baixo |
| ST-671 | O journal do sistema enche o disco raiz | BK-LG03 | baixo |
| ST-672 | O canal de atualização para em silêncio e a versão envelhece com CVEs | BK-LG35 | baixo |
| ST-673 | Um arquivo de chave é apontado como certificado e o agente passa a ler material secreto | BK-LG30: recusa na configuração e na leitura | baixo |

ST-674 a ST-679 ficam reservadas para esta frente.

## 6. Configuração

Seção `longevity` do `ops.json`. O exemplo completo está em [`deploy/hardening/ops/ops.example.json`](../../deploy/hardening/ops/ops.example.json). Para medir o sistema, o agente precisa do `/etc/os-release` do host montado só para leitura. Para a manutenção do banco, precisa de um arquivo 0600 com a URL do papel `possessio_maint`. Para reiniciar serviços, precisa da seção `update` (diretório de trocas) e do campo `service` nas sondas de gate e de borda.

## 7. Critérios de aceite

1. O gate grava 30 linhas num log com teto de 100 bytes: o seguidor lê as 30 linhas inteiras, em ordem, através de mais de 5 rotações, e nenhum arquivo termina no meio de uma linha (BK-LG02).
2. Um tipo `postgres` acima da cota e com o disco abaixo da reserva não perde nenhum arquivo (BK-LG01).
3. Com 250 dias de observações, uma passada com retenção de 90 dias apaga as mais velhas em lotes e mantém as recentes; uma falha de remoção é relatada e as tabelas ainda são medidas (BK-LG10, LG12).
4. Com certificados a 5 e 25 dias, uma CRL vencida, o sistema a 20 dias do fim do suporte e o relógio 3 minutos atrasado, uma rodada gera os alarmes crítico, aviso, crítico, crítico e crítico (BK-LG30..LG34).
5. O gate sem responder recebe 2 pedidos de reinício (com limite de 2 por hora) e depois um alarme crítico, que some quando ele volta. Nenhum reinício acontece durante um canário, e uma sonda de aplicação com serviço é recusada (BK-LG40).
6. Com 30 dias de série, perdendo 1 GiB de disco por dia acima da reserva, 4,5 GiB de memória e com o p99 triplicado na última semana, saem os alarmes de disco (crítico), memória, p99 e banco (BK-LG20..LG23).
