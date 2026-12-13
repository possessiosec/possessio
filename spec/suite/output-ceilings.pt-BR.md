# Tetos adaptativos de saída e cotas por aparelho (`BK-Q`)

[English](output-ceilings.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-29 · somente design, nada implementado. Decisão: [S-0034](adr/S-0034-output-ceilings.pt-BR.md) (aceita). Relacionados: [guard.pt-BR.md](guard.pt-BR.md) (contratos de pedido, orçamentos BK-F20..F22), S-0029 (limites da camada 7), S-0018 (postura `paranoia`), [bot-score.pt-BR.md](bot-score.pt-BR.md). Em caso de divergência, o inglês prevalece.

## 1. Por quê

Tudo o que o gate confere hoje é sobre o pedido que entra. O estrago de uma exploração que deu certo aparece no que sai: uma injeção que funciona devolve dez mil linhas onde a rota costuma devolver uma, e uma conta tomada baixa tudo o que alcança. O gate não sabe dizer se uma resposta é legítima, mas pode saber quanto cada rota e cada aparelho costumam receber e parar o que fica muito acima disso.

Esta spec acrescenta um motor que aprende tetos pelo histórico e os aperta sozinho, e dois usos dele na borda: a **guarda de saída** (por rota) e as **cotas por aparelho** (por aparelho, somando as rotas). O mesmo motor serve à política de saída do servidor em [host-containment.pt-BR.md](host-containment.pt-BR.md). Nada é instalado no servidor legado para esta spec.

Ela mede volume e contagem. Não entende conteúdo. Um vazamento pequeno e lento, dentro de todos os tetos, passa (§9).

## 2. O motor adaptativo (`BK-Q1x`)

| ID | Regra |
| --- | --- |
| BK-Q10 | Todo teto é `observado × (1 + folga)`, onde `observado` é o valor de referência da medida na janela de histórico (BK-Q21) e a `folga` depende da fase. |
| BK-Q11 | Fases, em ordem: `collect` (só mede, sem teto), `wide` (folga de 100 %), `mid` (folga de 75 %), `steady` (folga de 50 %). Exemplo: observado 5 MB dá 10 MB, depois 8,75 MB, depois 7,5 MB. |
| BK-Q12 | `collect` termina quando há 30 dias de histórico limpo daquela medida (`historyDays`, mínimo 30). Uma instalação que já tem 30 dias de histórico limpo ao ligar a função começa em `steady`. |
| BK-Q13 | `wide` e `mid` duram `stepDays` cada (padrão 14). O motor só passa à fase seguinte se nenhum estouro legítimo foi confirmado na atual (BK-Q62). Senão a fase recomeça e sai o evento `ceiling.step_held`. |
| BK-Q14 | Em `steady` o teto é recalculado todo dia. Pode descer sozinho. Nunca sobe sozinho acima do valor já aplicado: um `observado` maior só gera uma proposta (BK-Q16). |
| BK-Q15 | Apertar é automático. Afrouxar (subir um teto, alongar uma folga, voltar uma fase, desligar uma medida) exige um operador com motivo registrado e, em `paranoia`, duas assinaturas (BK-R14). |
| BK-Q16 | Quando o tráfego limpo chega repetidamente a 90 % de um teto, o motor propõe um valor novo na console, com a evidência. A proposta não tem efeito até ser aprovada. |
| BK-Q17 | O operador pode declarar janelas de calendário (fim de mês, de trimestre, de ano) por rota. Dentro da janela, a referência é a mesma janela do período anterior, quando ela existe no histórico. |
| BK-Q18 | Tetos, fases e aprovações viajam no bundle de política assinado (S-0024). Um gate nunca calcula um teto que bloqueia a partir de histórico que só ele tem. |

## 3. Higiene do aprendizado (`BK-Q2x`)

| ID | Regra |
| --- | --- |
| BK-Q20 | Só tráfego limpo ensina. Um pedido não entra no histórico quando a origem, a sessão ou o aparelho foi apontado pelo WAF, recusado pelo gate, pontuado no limiar de risco ou acima (BK-RS20), desviado para a zona de engano ou tocou uma isca (BK-Y2x). A marcação vale para trás na sessão. |
| BK-Q21 | `observado` é o maior valor depois de descartar o 0,1 % mais alto das amostras (`trim`, configurável entre 0 e 1 %). |
| BK-Q22 | Nenhum sujeito sozinho define um teto: cada aparelho, sessão ou endereço pesa no máximo 5 % das amostras de uma medida (`maxShare`). |
| BK-Q23 | Uma medida com menos de `minSamples` (padrão 1 000) amostras limpas ou menos de `minSubjects` (padrão 50) sujeitos distintos fica em `collect`, não importa quantos dias. |
| BK-Q24 | O histórico guarda só números por rota, por grupo e por janela: tamanhos, contagens, cardinalidades. Nunca corpos, valores de parâmetros nem identificadores em claro (valores distintos são contados por hash com chave, BK-Q43). Retenção: `historyDays` mais as janelas de calendário em uso, no máximo 400 dias. |

## 4. Guarda de saída, por rota (`BK-Q3x`)

| ID | Regra |
| --- | --- |
| BK-Q30 | Medida A, **bytes de uma resposta**, depois de descompactar. Acima do teto o gate encerra a resposta na hora e, se os cabeçalhos ainda não saíram, responde `502` com `output.RESPONSE_TOO_LARGE`; se já saíram, reinicia o stream. Esta medida não precisa do armazenamento de contadores. |
| BK-Q31 | Medida B, **bytes acumulados por sujeito** na rota, por hora e por dia. |
| BK-Q32 | Medida C, **pedidos por sujeito** na rota, por hora e por dia. |
| BK-Q33 | Medida D, **bytes e pedidos acumulados da rota inteira**, por hora e por dia. Só dispara o alarme `output.route_anomaly`. Nunca corta: um corte pela rota inteira deixaria um atacante gastar o orçamento e negar serviço a todo cliente legítimo, e deixaria usar a folga que os outros não usaram. |
| BK-Q34 | O sujeito é, nesta ordem: o aparelho validado (`possessio-device`), a sessão vinculada, senão o endereço do cliente escrito pela borda. Uma chave DPoP ou um cabeçalho de certificado não validados nunca são sujeito (mesmo motivo da S-0029). |
| BK-Q35 | Rotas de fluxo contínuo (server-sent events, downloads longos declarados, WebSocket) precisam ser declaradas `streaming`. Mantêm as medidas B, C e D e perdem a A. O `doctor` as lista. |
| BK-Q36 | Downloads legítimos grandes (extratos, exportações) ganham o próprio teto pelo próprio histórico. Uma rota nunca vista no histórico não tem teto e aparece no `doctor` como `uncovered`. |
| BK-Q37 | "Quantidade de consultas" nesta spec significa pedidos que chegam à rota. A borda não enxerga consultas ao banco; contá-las cabe ao sensor do servidor e fica para depois (§9). |

## 5. Cotas por aparelho, somando as rotas (`BK-Q4x`)

| ID | Regra |
| --- | --- |
| BK-Q40 | Cada aparelho validado tem uma cota diária para a aplicação inteira: bytes recebidos, pedidos e itens distintos consultados. |
| BK-Q41 | Os aparelhos são agrupados por tipo de uso (`groups`, por exemplo cliente, atendente, parceiro), declarado pelo operador ou tirado de uma claim que o provedor de identidade já envia. Aparelho sem grupo é `default`. |
| BK-Q42 | Um aparelho novo começa com a cota do grupo. Depois de 30 dias, a cota dele é a menor entre a do grupo e o próprio histórico com a folga atual. O histórico próprio só aperta. |
| BK-Q43 | Itens distintos: para os parâmetros que o operador declara, ou que o aprendiz marca como identificadores (segmentos de caminho e campos de query ou formulário com cardinalidade alta entre sujeitos e baixa por sujeito), o gate conta valores distintos por aparelho por dia com hash com chave e contador probabilístico. Os valores nunca são guardados. |
| BK-Q44 | Valor movimentado não entra nesta versão. Precisa de um campo declarado por rota e entra junto das ações de alto valor de [page-insertion.pt-BR.md](page-insertion.pt-BR.md) §5. |
| BK-Q45 | Sessão sem aparelho validado não é coberta pelas cotas, só pela guarda de saída. O `doctor` informa a parcela do tráfego nessa situação. |

## 6. Armazenamento dos contadores (`BK-Q5x`)

| ID | Regra |
| --- | --- |
| BK-Q50 | Os contadores acumulados (BK-Q31, BK-Q32, BK-Q40) ficam num armazenamento comum a todas as instâncias do gate, usado só para eles, para que o teto seja o mesmo em qualquer instância. É uma exceção registrada à decisão "sem contadores compartilhados" da S-0029, que continua valendo para os baldes da camada 7. |
| BK-Q51 | Os contadores têm janelas de hora e de dia e toleram segundos de atraso. As atualizações são em lote e assíncronas; o caminho do pedido lê uma visão local com no máximo `syncSeconds` de idade (padrão 2). O armazenamento nunca é lido de forma síncrona no caminho do pedido. |
| BK-Q52 | Com o armazenamento fora do ar, cada instância conta sozinha com cada teto acumulado dividido pelo número de instâncias vivas, emite `ceiling.store_down` e nunca cai para "sem teto". A medida A não é afetada. |
| BK-Q53 | O armazenamento guarda só hashes com chave dos sujeitos e números. Só o gate o alcança, por TLS mútuo, na rede tier-0 (S-0011). Perdê-lo perde no máximo as janelas correntes. |

## 7. Estouro, postura e visibilidade (`BK-Q6x`, `BK-Q7x`)

| ID | Regra |
| --- | --- |
| BK-Q60 | Cada medida tem um modo: `off`, `monitor`, `enforce`. `collect` é sempre `monitor`. A promoção a `enforce` é automática quando a fase sai de `collect` e a prontidão vale (BK-Q23, nenhum falso positivo confirmado em 14 dias). |
| BK-Q61 | Estouro de B, C ou de uma cota na postura `normal`: o primeiro da janela pede uma confirmação (biometria no aparelho, passkey no navegador) e, nas cotas, libera uma fatia extra de 25 % da cota; o segundo na mesma janela recusa com `429` `output.CEILING` ou `quota.EXCEEDED` e congela o sujeito naquela medida até a janela acabar ou o operador liberar. Onde não há como confirmar (sujeito por endereço), o primeiro estouro recusa. |
| BK-Q62 | O operador pode marcar um estouro como legítimo. Isso confirma um falso positivo, segura a fase (BK-Q13) e conta contra a prontidão. |
| BK-Q63 | Em `paranoia` toda folga cai para a metade da atual, não há fatia extra e o primeiro estouro recusa. Entrar exige uma assinatura, sair exige duas (S-0018). |
| BK-Q64 | Aparelho cadastrado não fica isento de tetos nem de cotas. |
| BK-Q70 | Eventos: `ceiling.proposed`, `ceiling.applied`, `ceiling.step_held`, `ceiling.store_down`, `output.cut`, `output.route_anomaly`, `quota.step_up`, `quota.exceeded`, cada um com rota ou grupo, medida, janela, fase e o sujeito em hash, para a trilha de auditoria e o SIEM (S-0019). |
| BK-Q71 | A console mostra, por rota e por grupo: valor observado, folga, fase, data da próxima descida, estouros dos últimos 7 dias, propostas pendentes e o botão de aprovar um teto maior com motivo. |

## 8. Ameaças

| ID | Ameaça | Mitigação | Regras | Residual |
| --- | --- | --- | --- | --- |
| ST-300 | Um teto recusa clientes legítimos (rotina rara, release que muda os tamanhos) | `collect` primeiro, confirmação antes da recusa, janelas de calendário, propostas a 90 %, liberação pelo operador | BK-Q12, BK-Q16, BK-Q17, BK-Q61, BK-Q62 | Médio |
| ST-301 | Um atacante autenticado infla o histórico antes de atacar, para ganhar um teto alto | Só tráfego limpo ensina, referência aparada, teto de peso por sujeito, mínimo de sujeitos | BK-Q20..Q23 | Médio |
| ST-302 | Um atacante gasta um orçamento compartilhado para negar serviço aos outros | As medidas que cortam são por sujeito; o total da rota só alarma | BK-Q31..Q34 | Baixo |
| ST-303 | Muitos sujeitos falsos ou roubados, cada um abaixo do teto por sujeito | Alarme da rota, cotas exigem aparelho validado, controles da matrícula, pontuação de risco | BK-Q33, BK-Q40, BK-Q45 | Alto (aceito: só detecção) |
| ST-304 | Exfiltração lenta abaixo de todos os tetos | Fora do alcance de medidas de volume; a cota diária limita o total por aparelho | BK-Q40 | Alto (aceito) |
| ST-305 | O armazenamento de contadores é derrubado para tirar os tetos | O plano B divide o teto por instância, nunca "sem teto"; alarme | BK-Q52 | Baixo |
| ST-306 | O armazenamento ou o histórico vaza quem acessou o quê | Só hashes com chave e números; rede tier-0; retenção limitada | BK-Q24, BK-Q43, BK-Q53 | Baixo |
| ST-307 | Um operador ou uma credencial roubada da console sobe um teto para ajudar um ataque | Afrouxar exige operador identificado e motivo, duas assinaturas sob ataque, evento no SIEM | BK-Q15, BK-Q70 | Médio |
| ST-308 | Compactação ou envio em pedaços esconde o volume real da medida A | Tamanho depois de descompactar, contado enquanto os bytes passam, corte no meio do stream | BK-Q30 | Baixo |
| ST-309 | O atacante leva o estrago para uma rota sem teto (nova, de fluxo contínuo, nunca vista) | O `doctor` lista rotas sem cobertura e de fluxo contínuo; a cota por aparelho soma todas as rotas | BK-Q35, BK-Q36, BK-Q40 | Médio |

## 9. O que não é feito aqui

- Ler o conteúdo da resposta (canários e campos de dono de outra conta) é a metade de conteúdo desta mesma guarda de saída: [output-content.pt-BR.md](output-content.pt-BR.md) (S-0038, `BK-QC`), com o mesmo sujeito e os mesmos modos, no `possessio-egress` no caminho da resposta, onde a medida A também fica.
- Contar consultas ao banco por pedido (exige o sensor do servidor ou um tracer).
- Valor movimentado por aparelho (BK-Q44).
- Um serviço global de limite de taxa para a camada 7 (a S-0029 o mantém fora).

## 10. Testes de laboratório propostos

| ID | Teste | Passa quando |
| --- | --- | --- |
| QT-01 | Explorar a injeção de SQL conhecida da aplicação de laboratório com o WAF desligado e despejar uma tabela | Com a guarda saem no máximo os bytes do teto da rota; sem ela, a tabela inteira |
| QT-02 | Uma conta válida pede 1 000 clientes distintos | A cota para no teto do grupo, depois de uma confirmação |
| QT-03 | Repetir os 657 perfis reais de navegação da bateria do sinal de caminho | Zero recusas e zero confirmações em `steady` |
| QT-04 | Um sujeito autenticado infla os tamanhos durante o `collect` | O teto resultante não se move além do que o teto de peso permite |
| QT-05 | Parar o armazenamento de contadores sob carga | Os tetos caem para o plano B por instância, sai `ceiling.store_down`, nenhum pedido passa sem teto |
| QT-06 | Latência acrescentada no caminho do pedido | p99 dentro do orçamento do gate (2 ms) com o armazenamento em uso |
