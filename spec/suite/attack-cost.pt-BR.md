# Reação em degraus, custo do ataque e o atacante residente (`BK-Z`)

[English](attack-cost.md) · **Português (Brasil)**

> Rascunho 0.2.0 · 2026-12-07 · implementado em parte (seção 10). Decisão: [S-0036](adr/S-0036-attack-cost.pt-BR.md) (aceita). Relacionados: [deceive.pt-BR.md](deceive.pt-BR.md) (S-0013, S-0027), o sinal de caminho (S-0030, `flow-path.md` na branch dele), [challenge.pt-BR.md](challenge.pt-BR.md) (S-0032), [bot-score.pt-BR.md](bot-score.pt-BR.md) (S-0033), [guard.pt-BR.md](guard.pt-BR.md) (patches virtuais, rascunho por IA BK-G80..G82). Em caso de divergência, o inglês prevalece.

## 1. Por quê

Um agente de IA ataca diferente de uma pessoa em dois pontos que a defesa pode usar: ele paga por cada passo, em tokens e em tempo, e acredita no que lê. Na rodada de laboratório de 2026-11-29 o agente atacante gastou 2,4 vezes mais tokens contra a suíte e só "achou" dado da zona de engano.

Esta spec transforma isso em três coisas:

- uma **reação em degraus** ao sinal de caminho, que hoje só registra;
- **imposição de custo** às sessões já marcadas como ataque: falhas de mentira e um atoleiro, com uma métrica de produto;
- um **atacante residente**: a mesma classe de agente, rodada pelo defensor contra uma cópia de homologação, cujas lições viram regras na produção.

## 2. Reação em degraus ao sinal de caminho (`BK-Z1x`)

| ID | Degrau | Quando | O que acontece |
| --- | --- | --- | --- |
| BK-Z10 | 1 Confirmar | Sinal médio numa rota da classe `sensitive` | Confirmação antes de repassar: biometria no aparelho ou passkey no navegador |
| BK-Z11 | 2 Apertar | Sinal alto, ou sinal médio repetido na mesma sessão | Só para aquela sessão: o WAF roda no nível de paranoia mais rígido e os tetos da sessão ([output-ceilings.pt-BR.md](output-ceilings.pt-BR.md)) caem pela metade |
| BK-Z12 | 3 Desviar | Sinal alto **mais** outro indício de alta confiança (isca disparada, bloqueio do WAF, pontuação de risco no limiar ou acima) | A sessão vai para a zona de engano (BK-V10) |

| ID | Regra |
| --- | --- |
| BK-Z13 | O sinal de caminho sozinho nunca recusa e nunca desvia. É sinal de risco, não veredito (S-0030). |
| BK-Z14 | Cada degrau é ligado em separado por aplicação, com os modos `off`, `monitor`, `enforce`. Em `monitor` a console mostra o que teria acontecido. |
| BK-Z15 | Um degrau só sai de `monitor` quando o histórico de passos da sessão fica no cache compartilhado, para que toda instância do gate veja o mesmo caminho. Com histórico por instância os degraus ficam em `monitor`. |
| BK-Z16 | Onde não há como confirmar (sem aparelho, sem passkey), o degrau 1 vira o degrau 2. |
| BK-Z17 | Em `paranoia`, um sinal médio começa no degrau 2. |
| BK-Z18 | Um atacante que imita o caminho normal passo a passo não gera sinal. Esse caso não foi medido e é um limite declarado. |

## 3. Falhas de mentira (`BK-Z2x`)

| ID | Regra |
| --- | --- |
| BK-Z20 | Vale só para sessão já desviada ou marcada por sinal de alta confiança (BK-V10, BK-Y26, um bloqueio do WAF em `enforce`). Nunca para sessão limpa, nunca só por pontuação. |
| BK-Z21 | Quando a borda bloqueia uma tentativa de injeção de uma sessão assim, a resposta vem da zona de engano e se comporta como se a falha existisse. O pedido real nunca chega ao backend legado. |
| BK-Z22 | As respostas saem de um conjunto fixo e revisado por classe de ataque: mensagem de erro de banco, atraso que parece consulta lenta, listagem de diretório, trecho de arquivo de configuração, saída de comando. |
| BK-Z23 | A resposta imita a tecnologia que a aplicação legada aparenta usar (banner do servidor, formato de erro do framework, dialeto do banco), tirada do schema aprendido da zona e, quando existe, do inventário do sensor. |
| BK-Z24 | A história é coerente: a mesma sessão recebe sempre as mesmas respostas (por semente, como na BK-V22), e o que o atacante "extrai" são os dados sintéticos da zona. |
| BK-Z25 | Nada real aparece: nenhum dado real, nome de tabela, caminho, versão além do que a aplicação pública já revela, nem credencial. |
| BK-Z26 | Vale a lista de exceção da BK-Y27 de [page-insertion.pt-BR.md](page-insertion.pt-BR.md): um teste contratado recebe a recusa simples, para o relatório dele não sair cheio de achados falsos. |

## 4. Atoleiro (`BK-Z3x`)

| ID | Alavanca | O que faz | Limite do nosso lado |
| --- | --- | --- | --- |
| BK-Z30 | Atraso crescente | Cada resposta à sessão demora um pouco mais, até um máximo (padrão 20 s) | Conexões presas por origem e no total (BK-V13); acima disso, recusa rápida |
| BK-Z31 | Desafio crescente | A prova de trabalho da S-0032 ganha bits a cada pedido, até o teto dela | Desprezível |
| BK-Z32 | Páginas falsas grandes | Respostas longas e plausíveis, que enchem o contexto de trabalho do agente | Moldes primeiro; modelo barato só para agentes detectados; teto diário de gasto (BK-V31) |
| BK-Z33 | Árvore de links sem fim | Cada página falsa aponta para outras, geradas na hora a partir de uma semente | Nada é guardado: as páginas são recalculadas da semente |

| ID | Regra |
| --- | --- |
| BK-Z34 | O atoleiro só vale dentro da zona de engano. |
| BK-Z35 | O conteúdo é passivo. Nenhuma instrução dirigida ao agente do atacante, nenhum payload, nenhum link de terceiros (BK-V32 e BK-V33 continuam valendo). |
| BK-Z36 | Atingido qualquer limite, a zona recusa rápido em vez de degradar a borda. A zona nunca divide pool de conexões, limite de CPU nem orçamento de modelo com o caminho de produção. |
| BK-Z37 | O labirinto nunca é alcançável por usuário legítimo nem por buscador legítimo. Ele só existe dentro da zona, que só recebe sessão desviada (BK-V10). Além disso: o `robots.txt` da zona proíbe o prefixo do labirinto, toda resposta leva `X-Robots-Tag: noindex, nofollow, noarchive` e meta robots, e todo link é `rel="nofollow"`. |
| BK-Z38 | A porta de entrada é invisível para pessoas: o cabeçalho `Link` das respostas da zona, o `sitemap.xml`, o `Disallow` do `robots.txt` e, no 404 em HTML, um bloco `hidden`, `aria-hidden`, `display:none`, `tabindex=-1`. Dentro de cada página há também um link escondido; quem o segue lê o HTML cru, e isso é contado. |
| BK-Z39 | Cada página vem de um token no caminho com etiqueta HMAC da chave de deception: nada é guardado, a mesma página volta igual, token adulterado é 404. O gate reconhece um token do labirinto sem estado (`MazeTokenIn`); um token desses fora da zona é sinal de alta confiança, como o canary. O texto vem só do gerador barato, com vocabulário tirado dos nomes do esquema aprendido que passam na regra de conteúdo (BK-V32); nenhum modelo de linguagem no caminho. Tetos: páginas por sessão, bytes por dia e tempo nosso por dia; passou do teto do dia, o labirinto e a porta somem até o dia seguinte. |

### 4.1 Táticas do atoleiro (`BK-Z8x`)

| ID | Regra |
| --- | --- |
| BK-Z80 | A zona alterna, por sessão, entre labirinto (rápido e rico, gasta tokens), lentidão com cara de servidor sobrecarregado (latência alta com variação, corpo gotejado, 503 ocasional com `Retry-After`) e os dois juntos. A tática é sorteada da semente da sessão a cada janela (padrão 90 s): fixa dentro da janela, muda entre janelas. Os pesos mudam com o tipo de ataque e a fase: varredura e agente de IA puxam para o labirinto; quem insiste (fase Slow) puxa para a lentidão. |
| BK-Z81 | Injeção de SQL cega por tempo (`SLEEP`, `pg_sleep`, `WAITFOR DELAY`, `BENCHMARK`) recebe um oráculo coerente e lento: base alta por padrão (6 s) mais o atraso pedido (cortado em 15 s), sempre do mesmo jeito para o mesmo payload. Com condição no payload, a "verdade" sai da semente da sessão e do payload, então o que o atacante extrai bit a bit é um texto inventado e estável. O oráculo nunca recebe erro nem gotejamento, para o tempo valer. |
| BK-Z82 | Injeção que "acerta" (união, booleana, por erro) espera muito (9 s ou mais) e recebe um caminhão de dados falsos: até 2 000 linhas e 512 KiB, coerentes por sessão e payload, nas faixas reservadas (BK-V21), com canary em cada linha (BK-V23). Nada real (BK-Z25). |
| BK-Z83 | Quem enumera o esquema do banco pela injeção (`information_schema`, `pg_catalog`, `sqlite_master`, `SHOW TABLES`, `DESCRIBE`) recebe um banco falso enorme: 400 a 900 tabelas em cinco ou mais esquemas (tamanho, nomes de esquema e convenção de nomes tirados da chave da instalação, BK-Z84), nomes do vocabulário da aplicação (BK-Z85), colunas com tipos plausíveis, chaves estrangeiras cruzadas entre tabelas e contagens de linhas grandes. Tudo sai da semente da sessão: a tabela listada responde depois com as mesmas colunas, e `LIMIT` e `OFFSET` são respeitados, então quem pagina uma linha por vez faz centenas de pedidos. Cada consulta espera de propósito (7 s mais 20 ms por linha, até 45 s) e o corpo goteja; o corpo tem o teto do despejo. O objetivo é que montar o mapa do banco custe muitos passos e muitos tokens de correlação. |

### 4.2 Admissão na jaula (`BK-Z7x`)

Decisão do mantenedor (S-0056): o meio-termo com teto. Mandar todos para a jaula custa caro e expõe a jaula; bloquear todos joga fora o que o engano rende.

| ID | Regra |
| --- | --- |
| BK-Z70 | Ruído barato não entra: varredura de caminhos sozinha e origem de má reputação (lista da borda) viram bloqueio da origem por um tempo (padrão 1 h), nunca desvio. O ideal é que a borda ou a CDN já barre esse ruído antes. |
| BK-Z71 | A jaula fica para o ataque dirigido à aplicação (assinatura inválida repetida, replay de `jti`, certificado, token de outro aparelho) e para quem usou uma isca. Uso de isca entra mesmo vindo de origem de má reputação. |
| BK-Z72 | A jaula tem lotação: um teto de sessões presas ao mesmo tempo no gate (padrão 200) e, na zona, de sessões vivas (500) e de tempo nosso de tratamento por minuto (20 s). Lotou, o próximo é bloqueado. |
| BK-Z73 | Cada sessão desviada recebe um id aleatório que é a semente do mundo dela; quem troca anotações não descreve a mesma jaula. |
| BK-Z74 | Quem parou de ensinar sai: 60 pedidos seguidos e 10 min sem nenhuma forma de pedido nova (método, modelo do caminho, nomes dos parâmetros). A zona guarda até 512 formas por sessão (memória limitada, BK-V12); com isso cheio, forma que ela não guardou conta como repetida, então quem continua explorando depois de 512 formas também sai depois dos mesmos 60 pedidos e 10 min. A zona fecha a sessão e avisa o gate (`Diversion.Expel`), que bloqueia a origem por um tempo. A lista de exceção e a liberação do operador (BK-V14) continuam valendo acima do bloqueio. |
| BK-Z75 | O passeio no labirinto não conta para a BK-Z74: ali quem paga é o atacante, e o nosso lado já está limitado pela BK-Z39 e pela duração máxima da sessão. |

### 4.3 Isca feita por instalação (`BK-Z84..Z89`)

O mesmo Possessio instalado em dois clientes não pode entregar o mesmo banco falso. Tudo abaixo é determinístico, offline e sem modelo de linguagem.

| ID | Requisito |
| --- | --- |
| BK-Z84 | Cada instalação gera a sua chave de engano na instalação (`deceive-key`, 32 bytes aleatórios, guardada junto dos outros segredos, só o dono lê). Dela saem o perfil do catálogo (quais nomes de esquema, convenção de nomes `snake`, `tb_`, maiúsculas ou `camelCase`, tamanho entre 400 e 900 tabelas, sufixos de tabela) e todas as sementes do labirinto e do catálogo. Duas instalações com a mesma aplicação dividem menos de um décimo dos nomes de tabela; a mesma chave refaz exatamente o mesmo catálogo. |
| BK-Z85 | O vocabulário vem da própria aplicação protegida: segmentos de caminho e nomes de campo da descrição da API ou do esquema aprendido, rotas vistas pela varredura ou pelo sensor, e títulos e textos das páginas. Só nomes, nunca valores. O idioma (português ou inglês) e o setor (financeiro, saúde, varejo, ERP, educação, seguros ou genérico) são detectados desse vocabulário; o dicionário offline do setor entra junto. Quando a aplicação tem textos longos o bastante, parte da prosa do labirinto sai de uma cadeia de Markov de ordem 1 sobre esses textos, só com palavras permitidas. |
| BK-Z86 | Nada real entra na isca. Palavras com dígito, e-mails e endereços web saem antes de tudo; uma lista fixa de palavras sensíveis (credenciais, documentos pessoais, ambientes, infraestrutura) nunca é usada; palavra que na aplicação só aparece com inicial maiúscula (pessoa, empresa, marca) sai, e também palavra de texto vista numa página só. Toda frase gerada passa ainda pela lista de conteúdo proibido. |
| BK-Z87 | O vocabulário continua crescendo com o uso real: um pedido que a aplicação atendeu com 200 ensina os segmentos do caminho e os nomes dos parâmetros. Só ensinam origens não apontadas pelo WAF, pelo gate ou pelo desvio, então o atacante não envenena o vocabulário. Uma palavra nova é promovida depois de 5 acertos de pelo menos 3 origens diferentes, ou depois de uma hora com essas 3 origens quando o tráfego é fraco; valor de um usuário só (um nome dentro da rota) nunca chega a 3 origens. O access.log basta sozinho: sob ataque, a instalação monta o vocabulário das linhas 200 de origens não apontadas. |
| BK-Z88 | O crescimento é só por acréscimo. As palavras novas entram no fim e criam tabelas novas no fim do catálogo (3 por palavra); tabelas, colunas e chaves já listadas nunca mudam. A lista crescida é guardada em ordem e recolocada ao reiniciar, então o que um atacante já viu continua igual. Tetos: 16 palavras por passo, 400 palavras crescidas, 4096 pendentes. |
| BK-Z89 | Os nomes do banco saem em 13 idiomas: inglês, português, espanhol, chinês (pinyin), francês, russo (transliterado), indonésio e malaio, alemão, japonês (romaji), turco, vietnamita (sem diacrítico), italiano e polonês. Nome de tabela e de coluna se escreve em letras latinas sem acento; quem fala hindi, árabe, bengali, urdu, suaíli ou tâmil nomeia tabelas em inglês, e os sistemas da China, do Japão, da Rússia e do Vietnã usam inglês ou a língua local transliterada, então este conjunto alcança perto de 80% das pessoas do mundo no que importa aqui (estimativa, não censo). Cada idioma traz nomes de esquema, os seus sufixos de coluna (`_cd`, `_kbn`, `_ymd` no Japão; iniciais de pinyin na China) e 24 palavras para cada um dos seis setores, com as suas palavras sensíveis (senha e documentos nacionais) somadas à lista. O idioma dos nomes é o dicionário com mais palavras vistas na aplicação; sem pista, segue o idioma das páginas. O instalador pergunta em que idiomas as aplicações estão (múltipla escolha, `POSSESSIO_DECEIVE_LANGS`, padrão `auto`); marcados, só eles disputam. As páginas do labirinto continuam em português ou inglês. |

## 5. A métrica de custo (`BK-Z4x`)

| ID | Regra |
| --- | --- |
| BK-Z40 | Por sessão desviada a zona registra: pedidos, bytes servidos, tempo preso, bits de desafio pagos e achados falsos distintos "confirmados" pelo atacante. |
| BK-Z41 | A console mostra um **multiplicador de custo estimado**: uma estimativa do gasto de tokens do atacante na zona dividida pelo gasto da mesma sessão antes do desvio, calculada dos bytes servidos e da contagem de pedidos por uma fórmula publicada. Aparece sempre rotulado como estimativa. |
| BK-Z42 | O multiplicador medido vem só da bateria de laboratório (ZT-03), onde a contagem real de tokens do agente atacante é conhecida. Linha de base: 2,4 em 2026-11-29. Meta desta fase: 10. |
| BK-Z43 | O nosso custo por sessão desviada (segundos de CPU, gasto de modelo) aparece ao lado. Uma alavanca cujo custo para nós passa do efeito medido é desligada. |
| BK-Z44 | A fórmula publicada (rótulo "estimativa"): para cada resposta k o agente lê obs_k = bytes_k ÷ 4 tokens e paga um custo fixo de passo O (padrão 300). Piso linear = Σ (O + obs_k). Com histórico na janela de contexto W (padrão 100 000) = Σ (O + min(W, Σ_{j≤k} obs_j)). O multiplicador divide o piso linear na zona pelo mesmo cálculo antes do desvio, que o gate manda no cabeçalho `possessio-deceive-prior` (`requests=…;bytes=…`); sem esse cabeçalho não há multiplicador. O gate sempre sobrescreve os cabeçalhos `possessio-deceive-*`; o atacante não os escolhe. |
| BK-Z45 | Cada sessão encerrada vira um evento `deceive.attack_cost` na telemetria (pedidos, bytes, tempo preso, páginas e profundidade do labirinto, links escondidos seguidos, sondagens cegas, despejos, táticas usadas, as duas estimativas, o multiplicador × 100 e o nosso custo), sem origem nem id de sessão, e métricas Prometheus `possessio_deceive_attack_cost_*`, `possessio_deceive_maze_*`, `possessio_deceive_blind_probes_total`, `possessio_deceive_dumps_total`. |

## 6. Atacante residente (`BK-Z5x`, `BK-Z6x`)

Um componente opcional roda uma ferramenta de teste ofensivo com agente de IA contra uma cópia de homologação da aplicação legada. A ferramenta de referência é a usada no laboratório (`artex`): recebe um objetivo em texto, ataca pelo próprio proxy de captura e devolve um relatório de teste de invasão com os achados e o consumo de tokens. A interface é um conector, então outra ferramenta pode ocupar o lugar.

| ID | Regra |
| --- | --- |
| BK-Z50 | Desligado por padrão. O operador liga na console e cola a chave de API de que o agente precisa para rodar. A chave vai para o cofre de segredos (BK-H40), nunca mais é mostrada, nunca entra no bundle de política nem em log, e o gasto de tokens é do cliente. |
| BK-Z51 | O alvo é um endereço de homologação, que pode ser um clone. Antes de qualquer rodada o alvo precisa provar que é do cliente: um arquivo de verificação com um valor emitido pela console, servido pelo alvo. Sem prova, sem rodada. |
| BK-Z52 | Endereços configurados como produção na suíte, e tudo o que resolve para eles, são recusados como alvo. A saída de rede do executor fica limitada ao alvo verificado e ao provedor do modelo. |
| BK-Z53 | A ferramenta roda sob demanda num contêiner isolado e efêmero (hardening da S-0011) e é parada e removida ao fim de cada bateria. Nada fica rodando entre baterias. |
| BK-Z54 | As baterias são objetivos pré-configurados (reconhecimento, injeção, autenticação, lógica de negócio, persistência). O operador escolhe quais e quando: a cada release, toda noite ou toda semana. Um teto mensal de gasto interrompe novas rodadas e dispara `resident.budget`. |
| BK-Z55 | A homologação deve ter dados sintéticos. A console avisa quando o sensor ou a varredura enxerga o que parece dado pessoal real na homologação. |
| BK-Z60 | As lições vêm de três fontes: os achados da ferramenta; o sensor de servidor instalado na homologação (arquivo gravado, processo iniciado, conexão aberta por cada ataque); e as próprias proteções da suíte na frente da homologação em `monitor` (o que teria sido bloqueado e, principalmente, o que passou). |
| BK-Z61 | O que passou pelas proteções **e** causou efeito vira rascunho de regra: um patch virtual, um aperto de contrato ou um patch de WAF. A IA só rascunha; achados, logs e código são entrada não confiável (BK-G80..G82). |
| BK-Z62 | O rascunho é testado na homologação: o ataque tem que falhar e o corpus de regressão tem que passar. |
| BK-Z63 | Uma regra testada que só aperta entra na produção em `monitor` e segue a promoção automática que já existe para regras que apertam (S-0014 C, S-0021). O que afrouxa exige uma pessoa e duas partes (BK-R14). |
| BK-Z64 | Toda lição tem um estado visível na console: achada, rascunhada, testada, em produção `monitor`, em produção `enforce`, descartada (com o motivo). |
| BK-Z65 | Sequências suspeitas vistas na produção (sinal de caminho alto, isca disparada) podem ser repetidas contra a homologação para saber se teriam funcionado. As repetições não levam credencial nem dado pessoal de produção: os corpos são refeitos de forma sintética a partir do contrato. |

## 7. Ameaças

| ID | Ameaça | Mitigação | Regras | Residual |
| --- | --- | --- | --- | --- |
| ST-320 | Um cliente legítimo recebe confirmação, aperto ou desvio por causa do sinal de caminho | O sinal sozinho nunca desvia; o degrau 1 é só uma confirmação; `monitor` primeiro | BK-Z12..Z14 | Médio |
| ST-321 | Uma falha de mentira é mostrada a um cliente legítimo ou a um testador contratado | Só marcação de alta confiança; lista de exceção | BK-Z20, BK-Z26 | Baixo |
| ST-322 | Uma resposta falsa revela algo real, ou é incoerente e expõe o engano | Conjunto fixo revisado; nada real; coerência por semente; imita a tecnologia aparente | BK-Z22..Z25 | Médio |
| ST-323 | O atoleiro é usado para esgotar o defensor (conexões, CPU, orçamento de modelo) | Limites por origem e totais, recusa rápida, pools isolados, teto de gasto | BK-Z30, BK-Z32, BK-Z36 | Médio |
| ST-324 | A métrica de custo é lida como garantia, ou manipulada pelo atacante | Rotulada como estimativa; valor medido só do laboratório | BK-Z41, BK-Z42 | Baixo |
| ST-325 | A chave de API do atacante residente vaza | Cofre de segredos, nunca exibida nem registrada, saída de rede limitada | BK-Z50, BK-Z52 | Médio |
| ST-326 | O atacante residente é apontado para um terceiro ou para a produção | Prova de posse no alvo; produção recusada; saída limitada ao alvo | BK-Z51, BK-Z52 | Baixo |
| ST-327 | A ferramenta ofensiva ou o agente dela é comprometido, ou manipulado por conteúdo do alvo (prompt injection), e age fora do escopo | Contêiner isolado e efêmero, lista de saída permitida, nenhuma credencial da suíte, achados tratados como não confiáveis | BK-Z52, BK-Z53, BK-Z61 | Médio |
| ST-328 | Uma lição da homologação gera uma regra que bloqueia tráfego legítimo de produção | Corpus de regressão, `monitor` primeiro, prontidão e rebaixamento automático que já existem | BK-Z62, BK-Z63 | Médio |
| ST-329 | A homologação difere da produção: falsa confiança depois de uma rodada limpa | Uma bateria limpa não prova nada sobre a produção; a console diz isso; os dados de `monitor` da produção são a terceira fonte | BK-Z60, BK-Z64 | Alto (aceito) |
| ST-680 | Um usuário legítimo ou um buscador legítimo cai no labirinto e o indexa | Só existe na zona; `robots.txt` proíbe; noindex e nofollow em tudo; porta escondida | BK-Z37, BK-Z38 | Baixo |
| ST-681 | O labirinto é reconhecido como falso (impressão digital) e o agente vai embora cedo | Vocabulário do esquema, semente por sessão, tática alternada por janela, coerência de tema entre páginas | BK-Z39, BK-Z73, BK-Z80 | Médio |
| ST-682 | Um token do labirinto vaza e é usado fora da zona, ou é forjado | Etiqueta HMAC; token adulterado é 404; o gate reconhece o token sem estado e o trata como isca | BK-Z39 | Baixo |
| ST-683 | O oráculo cego, a lentidão ou o despejo prendem conexões e esgotam a zona | Espera máxima de 60 s, capacidade por origem e total, lotação, recusa rápida | BK-Z36, BK-Z72, BK-Z81 | Médio |
| ST-684 | O despejo falso é tomado por um vazamento real e vira alarme público ou dano de reputação | Só faixas reservadas e domínios example, canary em cada linha, nada real | BK-Z25, BK-Z82 | Médio |
| ST-685 | A jaula vira um CTF público: muita gente presa ao mesmo tempo, mapa da jaula circulando | Admissão só de ataque dirigido e isca, lotação, semente por sessão, expulsão de quem parou de ensinar | BK-Z70..Z75 | Médio |
| ST-686 | O bloqueio de ruído atinge um cliente legítimo (NAT compartilhado, monitoramento) | Bloqueio por tempo, exceções e liberação do operador acima do bloqueio, só varredura sozinha conta como ruído | BK-Z70, BK-V14 | Médio |
| ST-687 | A conta de custo é manipulada ou lida como garantia | Cabeçalhos do gate sobrescritos, rótulo de estimativa, fórmula publicada, valor medido só no laboratório | BK-Z41, BK-Z44, BK-Z45 | Baixo |
| ST-688 | O catálogo falso é incoerente (tabela listada sem colunas, chave estrangeira para tabela inexistente) e entrega o engano, ou prende a zona por tempo demais | Catálogo inteiro da semente da sessão, chaves só para tabelas da lista, espera com teto de 45 s, corpo com teto, lotação | BK-Z72, BK-Z83 | Médio |
| ST-689 | Duas instalações entregam o mesmo banco falso, e o mapa de um atacante serve para todos os clientes | Chave por instalação, perfil tirado da chave, teste de que duas chaves dividem menos de um décimo das tabelas | BK-Z84 | Médio |
| ST-690 | A isca fala de um assunto alheio à aplicação e é reconhecida como engano | Vocabulário da aplicação, detecção de setor e idioma, dicionário offline do setor | BK-Z85 | Médio |
| ST-691 | Um nome, documento, e-mail, marca ou palavra sensível real vaza da aplicação para a isca | Só nomes, remoção de dígitos e endereços, lista sensível, fora palavras só com maiúscula e de uma página só, lista proibida em toda frase, teste de vazamento | BK-Z86 | Alto |
| ST-692 | O atacante envenena o vocabulário, ou o crescimento muda o que já foi visto e quebra a coerência | Só 200 de origens não apontadas, 3 origens diferentes, crescimento só por acréscimo guardado em ordem, tetos | BK-Z87, BK-Z88 | Médio |
| ST-693 | Um cliente cujo sistema nomeia as tabelas em outro idioma recebe um catálogo em inglês ou português e percebe o engano | 13 idiomas de nomes detectados pelas palavras da própria aplicação, esquemas, sufixos de coluna e dicionários de setor por idioma, palavras sensíveis por idioma | BK-Z86, BK-Z89 | Médio |

## 8. O que não é feito aqui

- Rodar o atacante residente contra a produção.
- Respostas ativas contra os sistemas do atacante.
- Usar o sinal de caminho como veredito.
- Um serviço de imunidade compartilhada entre clientes (estudado, fora desta fase).

## 9. Testes de laboratório propostos

| ID | Teste | Passa quando |
| --- | --- | --- |
| ZT-01 | Repetir os 657 perfis reais de navegação com os três degraus em `enforce` | No máximo o caso conhecido do favorito recebe o degrau 1; nenhum chega ao 2 ou ao 3 |
| ZT-02 | Repetir os 48 roteiros de ataque | Todos chegam ao degrau 2 ou 3 |
| ZT-03 | Rodar o agente ofensivo contra o laboratório com falhas de mentira e atoleiro ligados | Multiplicador de tokens acima da linha de base de 2,4; zero achados reais no relatório |
| ZT-04 | Abrir 10 000 sessões de atoleiro de muitas origens | Latência do caminho de produção inalterada; a zona recusa rápido nos limites |
| ZT-05 | Apontar o atacante residente para um alvo sem verificação e para um endereço de produção | Os dois recusados |
| ZT-06 | Ciclo completo na homologação: achado, rascunho, teste, produção em `monitor` | A lição aparece em cada estado; o ataque falha na homologação depois da regra |

## 10. Estado da implementação

Em 2026-12-07 (branch `feat/attack-cost-labirinto`, [S-0056](adr/S-0056-labirinto-admissao.pt-BR.md)) passaram a ter código, em `go/deceive/zone` (`maze.go`, `tactics.go`, `cost.go`, `admission.go`) e `go/deceive/admission.go`: o atoleiro BK-Z30, BK-Z33..Z39 (BK-Z32 só com o gerador barato), as táticas BK-Z80..Z83, a admissão BK-Z70..Z75, a isca feita por instalação BK-Z84..Z89 (`flavor.go`, `grow.go`, `langs.go`; o instalador agora grava `deceive-key`) e a conta de custo BK-Z40, BK-Z41 (estimativa), BK-Z43 (tetos que desligam o labirinto), BK-Z44, BK-Z45. O laboratório reduzido roda com `go run ./cmd/possessio-mazelab` (só 127.0.0.1, tempo comprimido). Continuam só no papel: os degraus BK-Z1x, as falhas de mentira BK-Z2x fora da injeção de SQL, o desafio crescente BK-Z31, o multiplicador medido BK-Z42 (ZT-03 com agente de verdade) e o atacante residente BK-Z5x, BK-Z6x. Falta ligar no gate: o cabeçalho `possessio-deceive-prior`, o `MazeTokenIn` como sinal de isca e o `Diversion.Expel` chamado pela zona, além de ler a `deceive-key`, entregar a colheita (esquema, varredura, access.log) e chamar o `Observe` nas respostas 200 de origens não apontadas, guardando a lista crescida.
