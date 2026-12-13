# `possessio-fence`: regra de firewall no host legado, comandada pelo painel de controle

[English](fence.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-28 · decisão [S-0017](adr/S-0017-fence.pt-BR.md) (**aceita** em 2026-11-28, variante B). Implementado em `go/sensor/cmd/possessio-fence` e `go/sensor/internal/fence`, na branch `feat/sensor`; NT-30..NT-41 verdes, NT-40 com `iptables` 1.4.7 real (§4.1). Em caso de divergência, vale o inglês.

## 1. Por quê

O sensor detecta quem fala com a aplicação sem passar pelo gate ([sensor.pt-BR.md §8.1](sensor.pt-BR.md)). O mantenedor pediu que um operador possa fechar esse bypass pelo painel de controle da solução, criando uma regra de firewall específica no servidor web legado, para que a porta da aplicação aceite só o gate.

Isso exige root ou Administrador e uma mudança no host do cliente, o que o sensor nunca pode fazer (BK-N20, BK-N21, BK-N25). Por isso a capacidade fica num **componente separado, opcional e privilegiado**, o `possessio-fence`, que o cliente instala à parte do sensor e que fica desligado até lá. O sensor continua só leitura e sem privilégio.

## 2. Arquitetura

```mermaid
sequenceDiagram
    participant op as Operador(es) no painel
    participant cp as Plano de controle / coletor
    participant f as possessio-fence (root, host legado)
    participant fw as Firewall do host
    op->>cp: simulate (assinado)
    f->>cp: busca comandos (mTLS de saída, a cada 30 s)
    cp-->>f: simulate
    f->>f: monta regras, lê conexões
    f->>cp: resultado: regras, origens que seriam bloqueadas, hash do plano (envelope assinado)
    op->>cp: apply do hash do plano (uma ou duas assinaturas)
    f->>cp: busca
    cp-->>f: apply
    f->>fw: chain ou tabela própria, libera o gate, descarta o resto na porta da aplicação
    f->>cp: aplicada, provisória (confirmar em 5 min)
    op->>cp: confirm (saúde do gate vista no painel)
    f->>cp: busca, confirm, health checks continuam
    Note over f,fw: sem confirm no prazo, ou health falha 3 vezes: regra removida e reportada
```

## 3. Regras (`BK-N11x`, `BK-N12x`)

| ID | Regra |
|---|---|
| BK-N110 | O `possessio-fence` é um binário e um pacote separados, instalados à parte, desligados por padrão. Roda como root ou Administrador porque firewall exige. Não compartilha processo, chave, configuração nem estado com o sensor. Nunca lê arquivos da aplicação e nunca roda indicadores de código. |
| BK-N111 | **Nada de entrada.** O fence busca comandos numa URL configurada do plano de controle a cada 30 s, por HTTPS com certificado de cliente e o plano de controle fixado por chave (como na BK-N62). Nunca escuta em socket. |
| BK-N112 | **Comandos assinados.** Um comando leva: versão, id aleatório, id do host alvo, número de sequência estritamente maior que o último executado pelo host, horários de emissão e de expiração (no máximo 15 minutos de distância, tolerância de relógio de 2 minutos), ação (`simulate`, `apply`, `confirm`, `remove`), a regra e, no `apply`, o hash da simulação que ele aplica. O corpo é assinado com Ed25519 por chaves de operador; a assinatura cobre os bytes exatos. |
| BK-N113 | **Quem pode mandar.** As chaves públicas dos operadores e o número de assinaturas distintas exigido para `apply` (padrão 1, S-0017 variante B; 2 como opção) ficam na configuração **local** do fence, de root. Um painel comprometido não consegue acrescentar chave nem baixar o limite. `simulate`, `confirm` e `remove` precisam de uma assinatura; nenhum deles cria bloqueio. |
| BK-N114 | **Escopo fixo.** Uma regra só: (a) para TCP, (b) numa porta listada em `ports` na configuração local (as portas da aplicação), nunca 22, 3389, 5985 ou 5986, (c) libera loopback e as origens listadas (no máximo 64 redes IPv4 ou IPv6) e descarta todo o resto para essa porta, inclusive conexões já estabelecidas vindas de outras origens, porque elas são o bypass. Nunca mexe em outra porta, no tráfego de saída nem em regras que não criou. As entradas são lidas como números e prefixos antes do uso. |
| BK-N115 | **Simular antes de aplicar.** O `simulate` monta os comandos exatos do backend e lê as conexões estabelecidas na porta, e reporta: os comandos, as origens atuais que seriam bloqueadas, se alguma origem permitida foi vista, e um hash do plano sobre tudo isso. O `apply` precisa citar o hash do plano de uma simulação da mesma regra feita nos últimos 30 minutos; senão é recusado. |
| BK-N116 | **Sem trancar o gate por padrão.** Se a simulação não viu nenhuma origem permitida na porta (endereço do gate errado, NAT, gate parado), o `apply` é recusado, a menos que o comando ligue `accept_unseen_gate`, que o painel mostra como aviso. |
| BK-N117 | **Aplicar e confirmar.** Uma regra aplicada é provisória. Se um `confirm` não chegar dentro da janela (padrão 5 minutos, no máximo 30), o fence a remove sozinho e reporta `rolled_back: not_confirmed`. Um `apply` numa porta que já tem regra confirmada guarda essa regra como a anterior: o rollback por `not_confirmed` ou `backend_failed` a restaura, e a porta nunca fica aberta; só o rollback por saúde (BK-N118) remove tudo. Um `confirm` que chega depois da janela é recusado com `confirm_window_closed` e a regra é desfeita na hora (decisões P-B e P-C, 2026-11-28). |
| BK-N118 | **Rollback em falha.** Depois da confirmação, o fence continua verificando, a cada 30 s, que alcança o plano de controle e, quando configurada, que uma URL de saúde através do gate responde 2xx ou 3xx. Três falhas seguidas removem a regra e reportam `rolled_back: health`. A disponibilidade do cliente vale mais que o bloqueio; o rollback é um alarme, nunca silencioso. |
| BK-N119 | **Backends.** Uma regra por porta, para que removê-la nunca mexa em outra coisa. Linux: `nft` com tabela própria `inet possessio_fence_<porta>` (uma chain base no hook de entrada, cujo `accept` encerra só essa chain) quando o `nft` existe; senão `iptables` e `ip6tables` com chain própria `POSSESSIO-FENCE-<porta>`, chamada da primeira posição do `INPUT` (CentOS 6 e outros hosts legados); `RETURN` para loopback e as origens permitidas, depois `DROP`. `no_ipv6` pula o `ip6tables` em kernels sem a tabela filter dele. Windows: uma regra de bloqueio `netsh advfirewall` chamada `Possessio Fence <porta>` para o complemento das origens permitidas e do loopback; no Windows Firewall bloqueio vence liberação, então a regra de liberação que já existe continua servindo o gate. Os comandos rodam por caminho absoluto com vetor de argumentos, nunca por shell. |
| BK-N120 | **Não persiste sozinha.** As regras vivem no firewall em execução. No início o fence reaplica só uma regra **confirmada** do seu estado; uma provisória é removida e reportada como `rolled_back: not_confirmed`. A cada ciclo ele verifica se a regra confirmada está presente e a reaplica se um reload a removeu (`drift_reapplied`). |
| BK-N121 | **Auditoria.** Todo comando recebido, a verificação, a simulação, os vetores de argumentos exatos executados com os códigos de saída, confirmações, rollbacks e desvios saem como envelopes assinados e encadeados (BK-N60) com chave e cadeia próprias do fence, e num log local legível só por root. |
| BK-N122 | **Remoção.** O `remove` apaga a tabela ou chain do fence e as regras dela. Um comando local de emergência (`possessio-fence clear`, executado por root) faz o mesmo sem o plano de controle e reporta no próximo contato. |
| BK-N123 | **Repetição.** Um comando é recusado quando expirado, ainda não válido, para outro host, com sequência que não é maior que a última executada, ou com id já visto. Um comando que passou por assinatura, horário, host e repetição é consumido mesmo se for recusado depois (escopo, plano, trava), para nunca poder ser repetido. |
| BK-N124 | **O painel.** O painel de controle (S-0008: o console é a parte comercial) só coleta as assinaturas dos operadores e enfileira comandos. Tudo o que decide o que chega ao host (formato, verificação, escopo, simulação, rollback) está nesta especificação aberta e no fence aberto. O repositório aberto traz o `possessio-fence sign` e uma fila no coletor de referência no lugar do painel. |
| BK-N125 | Três camadas de build como o sensor (BK-N11): caminho `iptables` no CentOS 6, `netsh` no Windows Server 2008 R2 e 2012. |

## 4. Testes (`NT-3x`, `NT-4x`)

| Teste | Cenário | Esperado | Regras |
|---|---|---|---|
| NT-30 | Comando com assinatura inválida, expirado, para outro host, sequência antiga, id repetido, uma assinatura quando são exigidas duas | Cada um recusado com o motivo, auditado | BK-N112, BK-N113, BK-N123 |
| NT-31 | Porta fora da lista local, porta 22, 65 redes, prefixo inválido, UDP | Recusado antes de qualquer comando rodar | BK-N114 |
| NT-32 | Simulação para `nft`, `iptables` e `netsh` | Vetores de argumentos exatos; o `netsh` bloqueia o complemento das origens permitidas, IPv4 e IPv6 | BK-N115, BK-N119 |
| NT-33 | `apply` sem simulação, com hash de plano de outra regra, depois de 30 minutos | Recusado | BK-N115 |
| NT-34 | Simulação com uma conexão de fora do gate e nenhuma do gate | Reporta a origem que seria bloqueada e `allowed_source_seen: false`; `apply` recusado sem `accept_unseen_gate` | BK-N115, BK-N116 |
| NT-35 | `apply` sem `confirm` dentro da janela | Regra removida, `rolled_back: not_confirmed` | BK-N117 |
| NT-36 | Regra confirmada, health falha três vezes | Regra removida, `rolled_back: health` | BK-N118 |
| NT-37 | Regra confirmada removida por um reload do firewall | Reaplicada no ciclo seguinte com `drift_reapplied` | BK-N120 |
| NT-38 | Reinício com regra confirmada e com regra provisória no estado | A confirmada é reaplicada; a provisória não | BK-N120 |
| NT-39 | Toda execução de um backend | Caminho absoluto da lista permitida, vetor de argumentos, sem shell | BK-N119 |
| NT-40 | `iptables` real num contêiner `centos:6` com `NET_ADMIN` | Depois do `apply`, a porta recusa origem de fora do gate e aceita o gate; depois do `remove`, aceita os dois | BK-N114, BK-N119 |
| NT-41 | Sequência completa simulate, apply, confirm, remove | Um envelope auditado por passo, cadeia verificada pelo coletor | BK-N121 |

### 4.1 Resultados por plataforma (2026-11-28)

- NT-30..NT-39 e NT-41: testes unitários e de ponta a ponta verdes no Go 1.24.7, 1.23.12 e 1.20.14, e com `-race`; vet com `GOOS=windows` no Go 1.20.
- NT-40: contêiner `centos:6` com `NET_ADMIN` numa rede bridge, o binário legacy-linux, `iptables` 1.4.7 do pacote do Oracle Linux 6 (mesmo fonte do RHEL 6; o vault do CentOS não estava alcançável) e o coletor de referência com `-fence-dir`. O simulate listou a origem fora do gate e viu o gate; depois do apply o gate respondeu e a outra origem não, e uma conexão dela aberta antes do apply foi cortada; um flush do firewall virou `drift_reapplied`; o remove devolveu o acesso às duas; com janela de 60 s e sem confirm a regra foi removida; o `clear` com o processo rodando removeu a regra uma vez e ela não foi reaplicada. O kernel do contêiner não tem a tabela filter do IPv6, então `ip6tables` e `nft` não rodaram num kernel real.
- Pendente: `netsh` no Windows Server 2008 R2 e 2012 (pergunta 2) e `nft` num host real.

## 5. Perguntas em aberto

1. A URL de saúde deve ser obrigatória para confirmar, para o painel não conseguir confirmar uma regra que já cortou o gate?
2. Os limites do `netsh` do Windows Server 2008 R2 no número de faixas de endereço remoto por regra **não foram verificados**.
3. Se o root apagar o estado do fence, a sequência recomeça e um comando ainda dentro dos 15 minutos de validade poderia rodar de novo. Só o root consegue, e o root já pode mudar o firewall; o estado deve ser ancorado no plano de controle (última sequência devolvida)?
