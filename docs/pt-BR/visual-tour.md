# Tour visual

[English](../visual-tour.md) · **Português (Brasil)** · [Español](../es/visual-tour.md) · [简体中文](../zh-Hans/visual-tour.md)

Diagramas, animações e resultados medidos da Possessio numa página só. Todo número vem de uma rodada de laboratório ou de uma contagem sobre o repositório, e a legenda diz qual. Caixas tracejadas ou pontilhadas marcam o que está só especificado ou é opcional; o que vale para saber o que já existe é o [Estado e roadmap](roadmap.md).

## A máquina que se pede

<img src="../visual/en/machine.svg" width="1000" alt="Máquina da proteção. Mínimo, abaixo do qual o instalador recusa: Ubuntu Server 24.04 LTS amd64, 3 vCPU (4 com o engano ativo), 8 GB de memória, 80 GB de SSD. Recomendado para produção: 4 vCPU, 16 GB, 120 GB de SSD.">

| | Mínimo (o instalador recusa abaixo) | Recomendado para produção |
|---|---|---|
| Sistema | Ubuntu Server 24.04 LTS, amd64 | Ubuntu Server 24.04 LTS, amd64 |
| vCPU | 3 (4 com o engano ativo) | **4** |
| Memória | 8 GB | **16 GB** |
| Disco | 80 GB SSD | **120 GB SSD** |
| Rede | IP público só para a CDN, ou atrás do balanceador | Idem, com IPv4 fixo |

RHEL, Rocky Linux ou AlmaLinux 9 (amd64) com SELinux em `enforcing` também servem; a lista completa de sistemas aceitos está no [README](../../README.pt-BR.md#instalar). O disco guarda quatro versões das imagens (a atual, duas anteriores e a do canário de atualização), cotas da auditoria e uma reserva para nunca encher; o `install.sh check` mostra a conta exata da sua máquina. O servidor web legado recebe só o sensor, que só lê.

## Como um pedido atravessa a Possessio

<img src="../visual/en/request-flow.gif" width="900" alt="Animação: aparelho, borda, Envoy, WAF, gate e legado. O pedido legítimo chega ao legado; a inundação para na borda; uma origem insistente leva 429 no Envoy; uma injeção de SQL conhecida leva 403 no WAF; um token roubado sem a chave do aparelho leva 401 no gate; o ataque certo é desviado para a zona de engano; um arquivo plantado no servidor é acusado pelo sensor; em observação, a recusa só é registrada.">

Cada etapa recusa o que é barato de recusar, e o caro só roda para quem passou. A borda que já existe (CDN, F5 ou parecida) segura o volume; o Envoy aplica limites baratos; o WAF para ataques conhecidos; o gate confere a posse do aparelho e o contrato da rota; o sensor vigia no servidor legado o que contorna o gate.

## Re-onboarding de uma conta do legado com passkey

<img src="../visual/en/reonboarding.gif" width="900" alt="Animação: a aplicação legada pede uma passkey presa ao aparelho, depois o login de sempre; a Possessio grava qual passkey entrou em qual conta; quando um sinal de ataque acusa o aparelho, a credencial é suspensa; sob ataque, passkey mais DBSC e uma conta por aparelho.">

Primeiro a passkey, depois o login de sempre do legado: o vínculo decide quem entra em qual conta. A caixa tracejada (desviar o aparelho suspeito para a zona de engano em vez de recusar) está especificada e ainda não tem código.

## Mapa da suíte

<img src="../visual/en/suite-map.svg" width="1240" alt="Mapa de todos os módulos da Possessio, agrupados em aparelho e clientes, borda, data plane, backend e operação, identidade, PKI de aparelhos, plano de controle, entrega em contêiner, registro de pedidos e privacidade, garantia, laboratórios, e robôs, agentes de IA e o último salto. Cada bloco mostra o nome do módulo.">

Cada bloco leva o nome do seu módulo ou binário. O bloco roxo tracejado (varredura OWASP ZAP) não está na versão publicada; os pontilhados da faixa de privacidade são lacunas documentadas e ainda não construídas.

## O Escudo, camada por camada

<img src="../visual/en/shield.svg" width="1260" alt="Diagrama do Escudo: quem chega, a borda que já existe, o Escudo na frente do legado (limites do Envoy, consulta de desvio, WAF, zona de engano, gate com posse, contratos do guard, sinal de caminho, decisão de desvio e log de decisão encadeado), o servidor legado com sensor e fence, e a operação.">

## Onde cada peça roda

<img src="../visual/en/deployment.svg" width="1000" alt="Máquina da proteção com Envoy, possessio-waf, possessio-gate, Redis, PostgreSQL, telemetria, console e coletor em contêineres, instalados pelo install.sh em cinco passos em ordem sobre uma base protegida; o servidor web legado mantém a aplicação e recebe o sensor, que só lê, e o fence opcional.">

## Visão de blocos

<img src="../visual/en/architecture.svg" width="1000" alt="Visão C4 nível 2 simplificada: clientes, borda, data plane, zona legada, identidade, PKI de aparelhos e control plane; o gate só lê o cadastro, e a matrícula é o único escritor.">

## Resultados medidos

### Agente de IA contra um legado: o freio progressivo do engano

<img src="../visual/en/chart-tarpit.svg" width="520" alt="Gráfico de barras: tempo de resposta mediano da zona de engano a cada 10 pedidos do atacante, de cerca de 0,1 s nos 30 primeiros até o teto de 15 s.">

Tempo de resposta mediano da zona de engano a cada 10 pedidos de um agente de IA ofensivo autônomo, na primeira sessão de engano (253 pedidos em 28 minutos, uma rodada de laboratório, DVWA em Ubuntu 14.04). A zona começa rápida, para o atacante se comprometer, e vai ficando lenta até o teto.

### Derrubada na camada 7

<img src="../visual/en/chart-dos-cpu.svg" width="440" alt="CPU do legado com uma origem inundando: 50 % sem Possessio, 16 % no modo normal, 6 % sob ataque."> <img src="../visual/en/chart-dos-p99.svg" width="440" alt="p99 do usuário legítimo na mesma inundação: 256 ms sem Possessio, 96 ms normal, 92 ms sob ataque.">

<img src="../visual/en/chart-slowloris.svg" width="440" alt="Conexões lentas presas no legado: 600 sem Possessio, 0 nos modos normal e sob ataque."> <img src="../visual/en/chart-costly-route.svg" width="440" alt="Rota cara: pedidos legítimos atendidos por segundo, de 20: 1,4 sem Possessio, 1,5 normal, 1,4 sob ataque.">

Um legado lento, com 8 processos, recebendo 20 pedidos legítimos por segundo durante cada ataque; mediana de 3 rodadas alternadas de 15 segundos (`deploy/lab/l7/compare.sh`). A máquina do laboratório estava muito carregada por outros trabalhos, então os números absolutos são piores que numa máquina calma e a variação entre rodadas é grande. O gráfico da rota cara é o honesto: uma rota que custa caro ao legado precisa de teto próprio, e os limites genéricos não a salvam. Inundação de muitas origens é trabalho da CDN ou do F5 na frente.

### Custo do gate

<img src="../visual/en/chart-gate-latency.svg" width="440" alt="Tempo de decisão do gate no p99: 1,8 ms, com meta de 2 ms."> <img src="../visual/en/chart-gate-memory.svg" width="440" alt="Memória do gate em carga: 24 MB.">

Teste de carga do laboratório: o gate decide entre 1,7 e 1,9 ms no p99, conforme a rodada, com meta de 2 ms, e usa 24 MB. O WAF soma de 1,0 a 2,4 ms no p99.

### Sinal de caminho

<img src="../visual/en/chart-path-signal.svg" width="440" alt="Sinal de caminho: 0,15 % dos clientes legítimos com sinal, 100 % dos roteiros de ataque com sinal.">

O sinal aprende quais passos costumam vir antes de cada ação e marca quem chega direto. Medido no DVWA com Chromium real em oito perfis de uso (657 clientes legítimos, 1 com sinal, que abriu a página por um favorito) e com 48 roteiros de ataque do laboratório, todos marcados. Um atacante que imita o caminho ainda não foi medido. O gate roda o sinal em monitor: ele nunca muda a decisão.

### Bateria ofensiva e laboratório da prova de conceito

<img src="../visual/en/chart-battery.svg" width="440" alt="Bateria ofensiva automatizada: 205 casos, 19 falhas reais achadas e corrigidas, 1 falha de desenho."> <img src="../visual/en/chart-poc-lab.svg" width="440" alt="Laboratório da prova de conceito: 143 ataques, 0 lacunas, 50 verificações de ponta a ponta.">

A bateria em Go ataca a API pública do código de produção; cada uma das 19 falhas que ela achou virou teste, e a falha de desenho virou teorema em Lean. O laboratório da prova de conceito rodou app, borda, Keycloak e matrícula juntos: 143 ataques, nenhum passou.

### 20 ameaças de IA contra um legado web

<img src="../visual/en/chart-ai-threats.svg" width="900" alt="Barras empilhadas para 20 ameaças de IA. Diminui a chance: 5 forte, 11 parcial, 4 não. Segura durante o ataque: 7 forte, 11 parcial, 2 não. Diminui o estrago: 2 forte, 9 parcial, 9 não.">

Nota qualitativa de cada ameaça em três perguntas, feita sobre o modelo de ameaças, as specs e o código. Não é medição em produção.

## Contrainteligência do engano

<img src="../visual/en/deception-counterintelligence.svg" width="1008" alt="Zona de engano isolada. Existe: dados sintéticos e credenciais-isca. Planejado, tracejado: mundo coerente por atacante, estado que fica, respostas com a cara da aplicação, aviso à equipe e ao SIEM quando a zona é testada e um detector independente que mede de fora.">

Um atacante cuidadoso, ou um agente de IA, confere se está falando com a aplicação ou com uma imitação. O plano é a zona passar nessa conferência e avisar a equipe. As caixas tracejadas ainda não têm código; [Estado e roadmap](roadmap.md) diz do que elas dependem.
