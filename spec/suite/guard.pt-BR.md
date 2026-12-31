# `possessio-guard`: contratos positivos, patches virtuais e regras de fluxo no gate

[English](guard.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-28 · contratos e patches virtuais implementados em `go/guard` e `java/guard`; fluxos e orçamentos (`BK-F*`) estão só especificados; ver [docs/pt-BR/roadmap.md](../../docs/pt-BR/roadmap.md). Decisão: [S-0014](adr/S-0014-guard.pt-BR.md) (aceito em 2026-11-28, variante C). Origem: um conceito externo, "Adaptive Application Security Gateway" (proxy sem agente com contratos positivos, estado de negócio, aprendizado guiado por integridade e virtual patching assistido por IA), revisado de forma adversarial no §2 e reduzido ao que cabe na suíte. Em caso de divergência, o inglês prevalece.

## 1. Por quê

O gate já prova **quem** chama e **de qual aparelho** (DPoP, mTLS do aparelho, passkey, DBSC). Ele não limita **o que** um chamador autenticado envia. Um adversário que opera um navegador ou um app de verdade, faz login e varia as entradas, humano ou agente de IA, passa em todas as checagens de posse e depois sonda o backend legado com campos malformados, rotas desconhecidas, IDs de objeto enumerados ou etapas puladas. Não dá para distinguir com confiança humano de agente, então o objetivo é restringir as operações permitidas, seja quem for que as execute.

O `possessio-guard` acrescenta essa restrição **dentro do mesmo núcleo de decisão** (S-0001): uma implementação, adapters finos, os mesmos modos (`off`, `monitor`, `enforce`), os mesmos pacotes de política assinados (BK-R), a mesma regra de falha fechada (BK-X5). O backend continua sem mudar e continua decidindo a autorização (README da suíte, "Fora do escopo").

## 2. Revisão adversarial do conceito

Cada item do conceito foi classificado pelo que o gate consegue fazer de fato sem tocar no backend. **Evidência** diz como sabemos: *confirmado* (lido na documentação do projeto), *provável* (uma fonte secundária), *não verificado* ou *raciocínio* (decorre do desenho, sem precisar de fonte externa).

| Item do conceito | Veredito | Na Possessio | Classe | Impacto | Esforço | Maturidade | Evidência |
|---|---|---|---|---|---|---|---|
| DPoP, mTLS, step-up com WebAuthn | Já coberto | BK-S, BK-A, BK-W | existe | Alto | nenhum | Implementado (DPoP) ou especificado | confirmado (este repositório) |
| Session Vault + DBSC | Já coberto como DBSC terminado no gate, vinculado ao cookie da aplicação | S-0009, BK-D | existe | Alto | nenhum | Especificado | confirmado (este repositório) |
| Contratos positivos por rota (tipos, formatos, tamanhos, enums, `additional: deny`) | Viável no gate quando o corpo tem buffer e o formato é JSON, form ou query | BK-G10..G14 | **MVP** | Alto | M | Prática comum (validação de OpenAPI) | raciocínio |
| "Contratos **e normalização**" | Normalizar e depois repassar cria um segundo parser que pode discordar do backend (smuggling, chaves duplicadas). **Substituído** por: recusar ambiguidade, repassar os bytes originais | BK-G20..G24 | **MVP** | Alto | M | Classe de ataque conhecida | raciocínio |
| Negação por padrão de rotas desconhecidas | Viável só em aplicações cujo conjunto de contratos é declarado completo; fora disso quebra rotas legítimas raras | BK-G12, BK-G13 | **MVP** (por aplicação) | Alto | P | — | raciocínio |
| Aprendizado de contratos pelo tráfego | Frequência não prova validade, e o tráfego pode ser envenenado. **Mantido só como proposta**, nunca como afrouxamento automático | BK-G60..G66 | MVP (aperto promovido sozinho com prontidão, S-0014 C) | Médio | M | Sem evidência externa; limites a ajustar nos pilotos | raciocínio |
| Patches virtuais como regras declarativas | Viável se só puderem **restringir** e tiverem validade | BK-G30..G35 | **MVP** | Alto | M | OWASP Virtual Patching Cheat Sheet | não verificado (cheat sheet não relida neste rascunho) |
| **Transformação** de requisição ou resposta por patch | Pode mudar a semântica e criar bugs novos. **Excluída** do MVP | — | excluído | — | — | — | raciocínio |
| Módulos WASM para lógica que a DSL não expressa | Código arbitrário no caminho da decisão. Limites do runtime do Envoy (combustível de CPU, memória) por chamada **não verificados**. **Pesquisa**, não MVP | BK-G40, BK-G41 | pesquisa | Médio | G | Proxy-Wasm existe; limites desconhecidos | não verificado |
| Coraza + OWASP CRS como WAF de base | Viável antes do gate; WAF de assinatura, não contrato. Implementado como `possessio-waf` (Go nativo por `ext_proc`, S-0021) depois de medido o filtro wasm | BK-G15, [waf.pt-BR.md](waf.pt-BR.md) | implementado | Médio | P | Coraza 3.8.1, CRS 4.25 | confirmado (laboratório, 2026-11-29) |
| Grafo de estado de negócio e tokens de transição assinados | Viável para operações de várias etapas **declaradas** (cotação → confirmação → execução) | BK-F10..F14 | depois (M11) | Alto | M | — | raciocínio |
| Capabilities de objeto contra IDOR/BOLA | Um ID visto numa resposta anterior **não é** autorização. Mantido como defesa em profundidade opcional a partir de fontes de entitlement declaradas, nunca vendido como autorização | BK-F11 | pesquisa | Médio | M | — | raciocínio |
| Orçamentos por identidade (taxa, concorrência, bytes, objetos distintos) | Viável; a cardinalidade de objetos distintos detecta enumeração sem o backend | BK-F20..F22 | depois (M11) | Médio | P | — | raciocínio |
| Vínculo com a release ("provar a versão do origin") | O gate não lê arquivos. Viável só com um **manifesto de release assinado** enviado pelo pipeline de deploy, por cluster upstream, nunca por header da requisição | BK-G50..G52 | MVP | Alto | M | Proveniência SLSA/in-toto existe | raciocínio |
| Hashes de arquivo, FIM, grafo arquivo → rota | Precisa de acesso ao CI ou de agente no host do backend | BK-G53 | **precisa de instrumentação do backend** | Médio | G | — | raciocínio |
| CPU, memória, número de SQL e syscalls por requisição | Precisa de OpenTelemetry no backend com trace id confiável; cgroups limitam grupos de processos, não requisições | BK-F21 | **precisa de instrumentação do backend** | Médio | G | OpenTelemetry maduro | raciocínio |
| DLP em campos do corpo da resposta | Precisa de buffer; vaza por streaming; não desfaz efeitos já feitos. O MVP fica com headers e tamanho | BK-G70, BK-G71 | depois / pesquisa | Médio | M | — | raciocínio |
| Patches gerados por IA | Úteis como **rascunho**, fora do caminho da requisição. A IA nunca assina nem implanta; a entrada dela (tráfego, logs, código) não é confiável, inclusive quanto a prompt injection | BK-G80..G82 | MVP (rascunho) | Alto | M | — | raciocínio |
| Enforcement no host (SELinux, Tetragon, Shirudo) | Fora do gate. Continua opcional, como no S-0011 (BK-H33) | BK-H33 | opcional | — | — | Shirudo não verificado | não verificado (a busca pelo site do projeto não achou nada; ver §15) |
| "Sem agente" mais "aprender com hashes de arquivos" | **Contradição**: integridade de arquivos não é sem agente | BK-G53 | — | — | — | — | raciocínio |
| "Nenhum LLM no caminho crítico" | Mantido como regra rígida | BK-G80 | MVP | Alto | nenhum | — | raciocínio |

O que a revisão tira do MVP: WASM, transformação de requisição e resposta, DLP no corpo da resposta, afrouxamento automático de contratos, capabilities apresentadas como autorização, tudo que precisa de arquivos, traces ou hooks de kernel no host do backend.

## 3. Arquitetura

```mermaid
flowchart LR
    c["Cliente"] --> px["Proxy (Envoy)<br/>Coraza/CRS opcional"]
    px -- "ext_authz (headers)<br/>ext_proc (corpo com buffer)" --> core
    subgraph core["Núcleo de decisão do possessio-gate"]
        id["Identidade e posse<br/>BK-E21 (sem mudança)"] --> amb["Checagem de ambiguidade<br/>BK-G20"]
        amb --> ct["Contrato<br/>BK-G10"]
        ct --> vp["Patches virtuais<br/>BK-G30"]
        vp --> fl["Fluxo e orçamentos<br/>BK-F (M11)"]
    end
    core -- "allow + Possessio-Context<br/>bytes originais" --> b[("Backend legado")]
    subgraph cp["Plano de controle (fora do caminho da requisição)"]
        oa["Importação de OpenAPI"] --> comp["Compilador + checagem de custo"]
        lr["Aprendiz: só propostas"] --> comp
        ai["Rascunho por IA a partir de achados<br/>(SARIF, DAST)"] --> comp
        comp --> tst["Testes: exploit + regressão"]
        tst --> sig["Assinatura humana<br/>(duas partes para afrouxar)"]
    end
    rel["Pipeline de deploy<br/>manifesto de release assinado"] --> cp
    sig -- "pacote assinado (BK-R)" --> core
    core -. "violações, sem valores" .-> lr
```

Ordem dentro do núcleo de decisão: identidade e posse primeiro (BK-E21, sem mudança), depois ambiguidade, contrato, patches e fluxo. Uma requisição que falha na posse nunca chega à etapa de contrato, então a telemetria de contrato nunca é alimentada por ruído não autenticado em rotas autenticadas. O plano de controle (importação de OpenAPI, aprendiz que só propõe, rascunho por IA, compilador, testes e assinatura humana) fica fora do caminho da requisição e entrega pacotes assinados pelo BK-R.

## 4. Contratos (`BK-G1x`)

| ID | Regra |
|---|---|
| BK-G10 | Um contrato pertence a uma rota (método, modelo de caminho, content type) de uma release da aplicação. Declara, por campo: tipo, formato (por exemplo `uuid`, `date`, `cpf` com dígitos verificadores), tamanho, intervalo, enum, obrigatoriedade, nulabilidade; e, por mensagem: `additional_fields: deny`, `duplicate_fields: deny`, bytes máximos do corpo, profundidade de aninhamento, tamanho de array e número de campos. Fontes, em ordem de preferência: um OpenAPI 3.x importado, um `possessio-guard.yaml` escrito à mão, uma proposta de aprendizado aprovada (BK-G62). Todas compilam para uma forma intermediária canônica, assinada no pacote de política (BK-R). |
| BK-G11 | A linguagem é declarativa e não é Turing completa: sem laços, sem funções de usuário, sem acesso a rede ou relógio. Padrões são RE2 (tempo linear). Predicados entre campos usam CEL com limite de custo verificado **na compilação**; o compilador recusa um contrato cujo pior caso passa do orçamento da rota. |
| BK-G12 | O modo do guard por rota reaproveita BK-X1..X6 (`off`, `monitor`, `enforce`, dono e validade para modos relaxados, nenhuma entrada do cliente escolhe modo). Uma rota com contrato assinado é `enforce` por padrão. Uma aplicação sem contratos começa com guard `off` e descoberta. Uma aplicação marcada `contract_set: complete` nega toda rota, método e content type que não declara. |
| BK-G13 | Em `monitor`, o guard avalia tudo e registra o que teria recusado (caminho do campo e tipo de violação), depois deixa passar. Rotas, campos e valores desconhecidos são contados por release para alimentar a descoberta e as propostas. |
| BK-G14 | Uma recusa responde 400 `contract_violation` (ou 404 `unknown_route`, 405, 413, 415) com motivo tipado e o caminho do campo, nunca o valor. A requisição nunca chega ao backend. |
| BK-G15 | Um WAF de assinatura (Coraza com OWASP CRS) roda antes do gate em todas as rotas, inclusive as com contrato, com modo `monitor`/`enforce` próprio. É camada extra; nunca substitui contrato, e a versão do conjunto de regras é fixada. Especificado em [waf.pt-BR.md](waf.pt-BR.md) (`possessio-waf`, S-0021). |

## 5. Ambiguidade e parsing (`BK-G2x`)

| ID | Regra |
|---|---|
| BK-G20 | O guard recusa entrada ambígua em vez de normalizar: chaves JSON duplicadas; parâmetros de query ou form duplicados que não foram declarados como array; UTF-8 inválido ou overlong; NUL; percent-encoding duplo ou misto no caminho; segmentos `.` ou `..`; barras codificadas; `Content-Length` e `Transfer-Encoding` juntos; mais de um `Content-Type`; `Content-Encoding` aninhado ou desconhecido; JSON com comentários, BOM ou dados depois do fim; inteiros fora do intervalo declarado ou acima de 2^53 em números JSON. |
| BK-G21 | O backend recebe os **bytes originais** que o guard validou. O guard nunca reserializa um corpo nem reescreve um caminho. |
| BK-G22 | O corpo recebe buffer até o limite da rota (padrão 1 MiB). Corpos maiores levam 413. Rotas com corpo em streaming (SSE, WebSocket, gRPC streaming, uploads grandes) precisam declarar `body: opaque`; para elas valem só regras de header, caminho, query e tamanho, e o `possessio doctor` lista todas as rotas opacas. |
| BK-G23 | `multipart/form-data` declara os nomes de parte permitidos, quantidade, tamanhos e content types; o conteúdo dos arquivos é opaco. |
| BK-G24 | Cada release do gate roda um corpus diferencial (request smuggling, chaves duplicadas, truques de codificação, casos de downgrade HTTP/2 para HTTP/1.1) e precisa recusar todo caso ambíguo. Um deploy pode acrescentar o framework do seu backend ao corpus para comparar vereditos (`doctor --probe`, só em hosts configurados). |

## 6. Patches virtuais (`BK-G3x`)

| ID | Regra |
|---|---|
| BK-G30 | Um patch virtual é uma regra assinada com: id, referência (CWE, CVE ou id do achado), alvo (aplicação, release, rota, campo), ação (negar, apertar um campo, bloquear uma rota, exigir step-up pelo BK-W, aplicar um orçamento), modo, dono, validade (≤ 90 dias, renovável só com link para a correção) e evidência: uma requisição de teste que reproduz o achado. |
| BK-G31 | Um patch só pode **restringir**. O compilador confere que o conjunto de requisições aceitas com o patch é subconjunto do conjunto aceito sem ele (patches compilam para predicados extras de negação ou restrições mais estreitas de campo). Reescrever requisição ou resposta não é patch e está fora do escopo. |
| BK-G32 | Antes da assinatura, o CI roda o patch contra a evidência (precisa ser recusada) e contra o corpus de regressão da rota: requisições gravadas em `monitor`, com valores trocados por sintéticos de formato válido (BK-G92). Qualquer regressão bloqueia a assinatura. |
| BK-G33 | Patches viajam no pacote de política assinado (BK-R12), aplicados de forma atômica com volta ao último válido. Um patch pode ir direto para `enforce` quando o corpus de regressão passa. Na assinatura ele grava uma regra de rebaixamento automático: se a taxa de recusa da rota passar do múltiplo configurado da linha de base, o patch volta para `monitor` e aciona o dono. Esse rebaixamento é o único afrouxamento permitido sem a segunda assinatura do BK-R14, porque foi aprovado antes, junto com o patch. |
| BK-G34 | Alarmes de validade a 14 e 3 dias. Um patch vencido **continua valendo** (tirar proteção por prazo é pior) e abre um incidente de dívida de segurança que escala toda semana até ser renovado ou aposentado. |
| BK-G35 | Quando o manifesto de release (BK-G50) diz que a correção está implantada, o patch vai para `monitor`; depois de uma janela de observação sem nenhuma ocorrência, ele é aposentado. Toda mudança de estado é auditada. |

## 7. Extensões (`BK-G4x`)

| ID | Regra |
|---|---|
| BK-G40 | O MVP não tem WASM nem código de usuário no caminho da decisão. Tudo compila para a forma intermediária avaliada pelo código do próprio gate. |
| BK-G41 | Item de pesquisa R1: uma extensão pode rodar como WASM dentro do gate (não como filtro Proxy-Wasm no proxy) só depois que um teste mostrar que o runtime escolhido impõe, por chamada, orçamento de CPU (combustível ou equivalente), teto de memória e timeout; sem host calls além de ler a requisição e devolver o veredito; sem rede, relógio ou estado compartilhado; assinada como um patch; falha ou orçamento esgotado é recusa para aquela rota. |

## 8. Vínculo com a release e integridade (`BK-G5x`)

| ID | Regra |
|---|---|
| BK-G50 | O conjunto de contratos e os patches se vinculam a um id de release do backend tirado de um manifesto assinado pelo pipeline de deploy (digest da imagem ou SHA-256 do artefato, digest do OpenAPI, rotas declaradas). O plano de controle o recebe; o gate sabe qual release atende cada cluster upstream por esse manifesto e pelos rótulos do orquestrador, **nunca** por um header mandado pelo cliente ou pelo backend. |
| BK-G51 | Durante um rolling deployment, o gate aplica o contrato da release que atende cada subconjunto upstream, ou a união de N e N-1 por uma janela limitada (padrão 2 h) quando o proxy não consegue rotear por subconjunto. Patches que miram N-1 continuam valendo até o manifesto confirmar que nenhuma instância de N-1 está atendendo. |
| BK-G52 | Desvio sem manifesto assinado (rotas novas desconhecidas, digest do OpenAPI mudou na sondagem, formato da resposta mudou) é **incidente**, nunca gatilho de aprendizado. |
| BK-G53 | Hashes de arquivo, raízes Merkle, FIM e o grafo arquivo → função → rota são entradas opcionais vindas do CI ou do `possessio-sensor` no host do backend ([sensor.pt-BR.md](sensor.pt-BR.md), S-0016), sempre como proposta. O gate nunca afirma conhecê-los sozinho. Precisa de instrumentação do backend; fora do MVP. |

## 9. Aprendizado (`BK-G6x`)

| ID | Regra |
|---|---|
| BK-G60 | O aprendizado só **propõe** uma diferença de contrato. Nunca muda sozinho um contrato em `enforce`. |
| BK-G61 | Ficam fora do aprendizado: requisições recusadas ou desviadas (BK-V), origens nas listas de exceção ou de pentest (BK-V14), rotas ou identidades com incidente aberto, tráfego fora de uma release assinada e identidades mais novas que a idade configurada. Nenhuma identidade, aparelho ou origem contribui com mais de 5 % das amostras de um campo. |
| BK-G62 | A promoção segue a variante C do [S-0014](adr/S-0014-guard.pt-BR.md) (aceita em 2026-11-28): uma proposta que só **aperta**, aprendida do tráfego ou importada do OpenAPI, é promovida de `monitor` para `enforce` sozinha quando o critério de prontidão do BK-G65 fecha. Uma proposta que **afrouxa** o que é aceito nunca é promovida sozinha: precisa de humano e da segunda assinatura do BK-R14. |
| BK-G63 | Uma proposta informa sua cobertura: amostras, identidades distintas, período, releases, valores vistos uma única vez. Enums só são propostos quando a contagem de distintos fica estável na janela; valores legítimos raros são listados para revisão, não descartados. |
| BK-G64 | Cada proposta é testada numa parte separada da janela (padrão 20 %) que não foi usada para inferi-la; qualquer recusa ali bloqueia a promoção. |
| BK-G65 | Prontidão para a promoção automática, medida na última janela de `monitor` da rota (padrão 14 dias, mínimo 7): (a) zero recusas na parte separada (BK-G64); (b) zero eventos de recusa simulada de identidades depois confirmadas como legítimas (chamados de suporte, lista de exceção, liberação manual); (c) pelo menos N amostras (padrão 1.000) de pelo menos M identidades distintas (padrão 50) e pelo menos dois ciclos de negócio da aplicação (por exemplo, dois fechamentos de mês, se a rota tem pico mensal); (d) toda requisição da janela atendida por uma release assinada (BK-G50) e nenhum incidente aberto na rota; (e) a proposta passa no compilador e no corpus de regressão (BK-G11, BK-G32). O gate assina a promoção com a chave do plano de controle e audita; nenhum humano é exigido. |
| BK-G66 | Depois de uma promoção automática, a checagem de prontidão roda todo dia. Taxa de recusa acima do múltiplo configurado da linha de base do `monitor`, qualquer falso positivo confirmado, uma release nova ou uma mudança de schema devolvem sozinhas o contrato da rota à versão anterior em `enforce` (ou a `monitor`, se não houver), acionam o dono e bloqueiam novas promoções automáticas naquela rota por 7 dias. Esses rebaixamentos são afrouxamentos pré-aprovados, como no BK-G33. |

## 10. Lado da resposta (`BK-G7x`)

| ID | Regra |
|---|---|
| BK-G70 | Headers de resposta por rota declarados no contrato (CSP, HSTS, `X-Content-Type-Options`, `Cache-Control: no-store` em dados pessoais) são postos pelo proxy. |
| BK-G71 | O MVP checa a resposta só quanto a content type declarado e tamanho máximo, e conta violações; DLP por campo no corpo da resposta é o item de pesquisa R4 (custo de buffer, vazamento por streaming, e o efeito colateral já aconteceu). |

## 11. Assistência de IA e achados (`BK-G8x`)

| ID | Regra |
|---|---|
| BK-G80 | Nenhum LLM roda no caminho da requisição. A assistência de IA roda só no plano de controle, para rascunhar contratos e patches a partir de achados. Não tem chave de assinatura e não implanta. Suas entradas (amostras de tráfego, logs, código, relatórios) são dados não confiáveis: segredos e dados pessoais saem antes; ferramentas e egress são restritos; a saída é só a forma intermediária, que precisa passar no compilador (BK-G11, BK-G31) e nos testes (BK-G32). |
| BK-G81 | Todo pacote com contratos ou patches é assinado por chave humana pelo BK-R; afrouxar exige duas partes (BK-R14). |
| BK-G82 | Achados entram em formatos neutros: SARIF 2.1.0 para ferramentas estáticas e dinâmicas, e um JSON documentado para evidência de pentest (requisição, recusa esperada, referência). O mesmo formato exporta o estado dos patches para registros de risco externos. |
| BK-G83 | Achados também podem vir da zona de engano (BK-V43): requisições que atacantes desviados enviaram, agrupadas por forma e sem credenciais (BK-V44). São o corpus negativo do patch (precisam ser recusadas); o corpus de regressão da rota continua sendo o corpus positivo (precisa passar). Só formas vistas em pelo menos duas sessões desviadas entram, para que uma sessão não transforme o próprio tráfego em regra de bloqueio. O mesmo leitor (`Findings.fromPentest`) as aceita sem mudança; `spec/contract/deceive-finding-sample.json` é a amostra compartilhada. |

## 12. Falha, latência e privacidade (`BK-G9x`)

| ID | Regra |
|---|---|
| BK-G90 | Guard indisponível ou pacote inválido: uma rota em `enforce` responde 503 com motivo tipado (BK-X5); um pacote que falha na verificação deixa o último válido em vigor (BK-R). Falha de telemetria nunca muda uma decisão. |
| BK-G91 | Cada rota tem um orçamento de latência para o guard. p50, p95 e p99 são medidos; acima do orçamento sobe um alarme; o guard nunca pula uma checagem para caber nele. |
| BK-G92 | Logs levam caminhos de campo e tipos de violação, nunca valores. Amostras guardadas para aprendizado e regressão são tokenizadas ou trocadas por valores sintéticos do mesmo formato, guardadas no máximo 30 dias, na região do próprio deploy (minimização da LGPD). |
| BK-G93 | Requisições capturadas nunca são reenviadas à produção. A única reprodução que a suíte faz é a avaliação em memória do patch contra a evidência e o corpus de regressão (BK-G32); nenhum componente do caminho do patch abre conexão de rede. Reproduzir um achado contra um sistema em execução é passo manual, feito só em laboratório isolado, com estado sintético, credenciais trocadas, destinos controlados e efeitos externos desligados, com autorização escrita. |

## 13. Fluxo e orçamentos (`BK-F`, marco M11)

| ID | Regra |
|---|---|
| BK-F10 | Uma aplicação pode declarar operações de várias etapas como um grafo pequeno (por exemplo `cotação → confirmação → execução`). Na resposta da etapa N, o gate emite um token de transição (JWS com a chave do gate, `exp` ≤ 5 min, `jti` de uso único, vinculado à sessão ou ao `jkt`, à instância da operação, ao id do objeto e à próxima ação permitida); a etapa N+1 sem token válido é recusada. |
| BK-F11 | Item de pesquisa R5: capabilities de objeto. Um id de objeto pode ser vinculado a um sujeito só quando vem de uma resposta de um endpoint declarado `entitlement_source` para aquele sujeito. É defesa em profundidade contra IDOR/BOLA, **não é autorização**: o backend continua decidindo. Desligado por padrão. |
| BK-F12 | Etapas irreversíveis consomem o `jti` da transição de forma atômica no cache compartilhado (BK-E44). Um retry com o mesmo `Idempotency-Key` declarado é repassado uma vez; o gate nunca repete sozinho uma etapa irreversível. |
| BK-F13 | Os tokens são por instância de operação, então abas paralelas e deep links não atrapalham um ao outro; revogar a sessão revoga seus tokens. |
| BK-F14 | Uma transição sensível pode exigir step-up vinculado à operação (BK-W). |
| BK-F20 | Orçamentos por identidade (`sub`, `device_id`, `jkt`) e rota: taxa, concorrência, bytes de resposta e **IDs de objeto distintos por janela** (enumeração). Estourar responde 429 ou step-up, conforme a rota. |
| BK-F21 | Desvios de latência e tamanho no upstream só geram alarme. Atribuir CPU, memória, SQL ou syscalls por requisição precisa de OpenTelemetry no backend com um trace id gerado pelo gate, item de pesquisa R2. |
| BK-F22 | Cancelar uma requisição no proxy não para o trabalho no backend; os orçamentos foram pensados para recusar trabalho novo, não para abortar trabalho em andamento. |

## 14. Critérios de aceite e testes

Cada teste é escrito antes do código (AGENTS.md) e roda no CI contra a pilha de referência com Envoy. A tabela completa, GT-01 a GT-27, está em [guard.md §14](guard.md#14-acceptance-criteria-and-tests); resumo:

- GT-01 a GT-07: violação de contrato recusada sem eco do valor, `monitor` registra, rota desconhecida em aplicação completa dá 404, ambiguidade recusada, bytes idênticos no backend, 413 e rotas opacas no `doctor`, regex catastrófica e CEL caro recusados pelo compilador.
- GT-08 a GT-11: patch que afrouxa recusado pelo compilador, patch sem evidência ou com regressão não é assinado, rebaixamento automático em pico de recusas, patch vencido continua valendo com incidente de dívida.
- GT-12 a GT-17: header de release ignorado, rolling deployment sem recusa legítima, rota nova sem manifesto vira incidente, envenenamento limitado a 5 % por identidade, afrouxamento com uma assinatura recusado, proposta que recusa a amostra separada não sobe.
- GT-18 a GT-21: nenhum valor bruto em logs e amostras, guard parado dá 503, prompt injection num achado não leva a nada assinado, latência p99 medida sem pular checagem.
- GT-25: proposta aprendida que aperta, com prontidão, sobe sozinha; num pico de recusas depois disso ela volta sozinha e aciona o dono; proposta que afrouxa continua só proposta.
- GT-27: outra grafia do mesmo caminho segue o contrato e os patches da rota declarada; caminho diferente não; duas grafias declaradas de propósito mantêm cada uma a sua regra.
- GT-22 a GT-24 (M11): token de transição ausente, de outro objeto ou repetido é recusado; duas abas concluem; enumeração acima do orçamento dá 429 ou step-up.

Medido no piloto, sem metas inventadas (os limites são definidos antes dos testes, por deploy): taxas de falso positivo e falso negativo contra um corpus funcional e adversarial autorizado, comparadas com Coraza/CRS sozinho; cobertura de rotas e estados; tempo do achado ao patch em `enforce`; tempo para rebaixar ou voltar; latência e memória por requisição.

## 15. Questões em aberto

1. Quais formatos de corpo além de JSON, form e query o primeiro piloto precisa (XML, SOAP, gRPC unário).
2. Se o proxy do ambiente alvo consegue rotear por subconjunto de release, ou se só a janela N ∪ N-1 se aplica (BK-G51).
3. Quais fontes de entitlement existem em aplicações legadas reais para o BK-F11, antes de qualquer trabalho com capabilities.
4. Se um deploy que já aplica OpenAPI num WAF ou API gateway anterior deve importar o mesmo documento, para as duas camadas nunca discordarem.
5. Shirudo: a nota de hardening da suíte (S-0011) diz que ele é construído sobre o Tetragon; o conceito diz que é incompatível com um Tetragon independente. As duas afirmações estão **não verificadas**; ler a documentação do próprio projeto antes de qualquer decisão sobre o R3.

## 16. Itens de pesquisa (fora de qualquer marco)

| ID | Item | Precisa de |
|---|---|---|
| R1 | Extensões WASM no gate com combustível, memória e timeout por chamada | Teste do runtime (BK-G41) |
| R2 | Atribuição de recursos por requisição | OpenTelemetry no backend; trace id vindo do gate |
| R3 | Enforcement no host: perfis SELinux/AppArmor, Tetragon, Shirudo | Agente no host do backend; BK-H33 |
| R4 | DLP no corpo da resposta | Orçamento de buffer; política de streaming |
| R5 | Capabilities de objeto a partir de fontes de entitlement | Aplicações reais para validar |
| R6 | Ajuste dos limites de prontidão do BK-G65 por tipo de aplicação | Taxa de falso positivo medida nos pilotos do M10 |

## 17. Gate instalado: o arquivo local assinado

Na instalação em contêiner não há plano de controle, então os contratos vêm de um arquivo no servidor da proteção, assinado com uma chave do operador. Vem ligado e sem contrato nenhum, e todo contrato começa em observação. `POSSESSIO_GUARD=off` no `host.env` desliga.

| ID | Requisito |
|---|---|
| BK-G94 | O gate lê `contracts.json` (`possessio-guard-file/1`: sequência e, por aplicação, um modo e um conjunto de contratos `possessio-guard/1`), `contracts.json.sig` (ECDSA P-256 sobre o SHA-256 dos bytes) e `operator.pub` da pasta em `POSSESSIO_GUARD_DIR`, na partida, a cada minuto e no SIGHUP. Cada arquivo é aberto uma vez e lido para a memória, no máximo 4 MiB; a assinatura é conferida sobre os bytes lidos, antes do parse do conteúdo, e são esses mesmos bytes que passam pelo parse (`go/guard/local_fifo_test.go`). Com `POSSESSIO_GUARD=off` o gate recebe `POSSESSIO_GUARD_DIR` vazio, não confere contrato nenhum e grava `guard-off` no log de decisão encadeado. Arquivo sem assinatura, alterado, inválido ou que não é mais novo que o em vigor não muda nada e vira alarme no log de decisão (`guard-refused`); sem nenhum aceito desde a partida, o gate roda sem contratos e avisa. O contrato só recusa com a aplicação em `enforce` no arquivo **e** no gate (`go/guard/local.go`, `go/cmd/possessio-gate/guard.go`). |
| BK-G95 | No gate instalado, o pedido cujo corpo a borda não entregou inteiro viola o contrato que lê o corpo (413 `body_not_inspected`), assim como a falta do corpo que a rota exige. Rotas declaradas opacas ficam de fora. |
| BK-G96 | O log de decisão registra o que o contrato achou na linha do pedido: `contract_action` (`would_deny`, `deny`, `failed`), `contract_type` e `contract_field`, um caminho declarado. Campo que o contrato não declara aparece no nível acima, porque o nome vem de quem chamou. Nunca um valor. Falha do contrato em observação nunca recusa; em `enforce` responde 503. |
| BK-G97 | A rota do contrato é achada com a comparação do gate (`gate.RouteKey`, ST-115): caixa, uma barra final e a codificação percentual do mesmo caminho não saem da rota, então o contrato e os patches virtuais dela valem. Ganha a rota mais específica; no empate, a grafia exata; depois, a primeira na ordem canônica. Rota declarada de propósito com outra grafia mantém as próprias regras. Num conjunto `complete`, só a grafia declarada é rota conhecida; enquanto ele observa, os patches em enforce ainda valem para as outras. O alvo enviado à aplicação nunca é reescrito. |

O que detecta: pedido a uma rota declarada com campo não declarado, tipo errado, valor fora dos limites, parâmetro repetido ou codificação ambígua. Dispara com `{"sku":"ABC-1234","quantity":2,"is_admin":true}` quando a rota só declara `sku` e `quantity`; não dispara com o mesmo corpo sem `is_admin`. **Falso positivo:** nenhum é esperado quando o contrato corresponde à aplicação; o quanto corresponde só se sabe pelo tráfego dela, por isso o `guard.sh promote` mostra quantos pedidos observados o contrato recusaria e pede ao menos 1000.

Custo, medido em 2026-12-23 num Apple M1 Pro (`BenchmarkLocalContracts`, 6 rodadas de 10.000 pedidos, uma rota com corpo JSON): 5,3 a 5,7 µs num pedido conforme e 1,4 a 1,5 µs numa violação. A decisão inteira do gate, com a prova DPoP, vai de cerca de 185 µs para cerca de 195 µs. Não foi medido em servidor nem sob carga.

Limites: uma chave de operador assina, então as duas partes do BK-R14 não são exigidas aqui. A maior sequência fica na memória do gate: depois de reiniciar, um arquivo mais antigo com assinatura válida é aceito. Pedidos em rotas `reonboard` e nos caminhos da assinatura do navegador do próprio Possessio não passam pelos contratos. Patches virtuais não fazem parte deste arquivo.

| ID | Ameaça | Mitigação | Regras |
|---|---|---|---|
| ST-1260 | Quem consegue gravar na pasta dos contratos, ou uma cópia restaurada de outro lugar, afrouxa um contrato ou põe um em `enforce` para recusar usuários legítimos | Só valem bytes assinados com a chave do operador; chave 0400 do root, em contêiner nenhum. **Residual:** o root do servidor pode trocar a chave e o arquivo | BK-G94, BK-CD83 |
| ST-1261 | O arquivo é apagado ou danificado para desligar os contratos | A última versão aceita segue em vigor; alarme no log encadeado, na console e no SIEM. **Residual:** se o gate reiniciar antes do conserto, roda sem contratos | BK-G94, BK-CO48 |
| ST-1262 | Um arquivo adulterado vira válido no próximo comando do operador, que assina o que estiver lá | Todo comando parte de um arquivo com a assinatura conferida; só o `sign` aceita outro conteúdo, depois de mostrá-lo inteiro | BK-CD83 |
| ST-1263 | Quem chama enche o corpo além do que a borda entrega ao gate, e o contrato não vê a violação | Corpo que não foi visto inteiro já é violação | BK-G95 |
| ST-1264 | Um defeito no código dos contratos derruba uma aplicação que só está em observação | Falha em observação é registrada e o pedido passa; 503 só em `enforce` | BK-G96 |
| ST-1265 | Um arquivo mais antigo e mais largo, com assinatura válida, é posto de volta | A sequência precisa crescer; o `guard.sh` nunca reaproveita uma, nem depois de o arquivo ser apagado. **Residual:** o piso do gate se perde ao reiniciar | BK-G94, BK-CD83 |
| ST-1266 | Um operador com pressa promove um contrato que não corresponde à aplicação, e usuários legítimos são recusados | Observação primeiro; contagem do que seria recusado e mínimo de pedidos; `undo` e `demote` sem reiniciar | BK-CD83 |
| ST-1267 | Uma console tomada muda um contrato, ou mostra em vigor um que não está | A console monta a pasta só leitura e não tem chave; confere ela mesma a assinatura e mostra o que o gate diz ter carregado; os comandos só levam nomes já conhecidos | BK-CO48 |
| ST-1268 | Dado pessoal ou segredo chega ao log e ao SIEM por um achado do contrato | Só o tipo e o caminho declarado; nome não declarado não é escrito | BK-G96 |
| ST-1287 | Um `promote` logo depois do `apply`, antes de o gate carregar o contrato novo, conta pedidos anteriores a ele (o log inteiro, ou desde um contrato mais antigo): o mínimo passa sem nada observado, e usuários legítimos são recusados | Só conta quando a última carga no log de decisão é a do arquivo em vigor, a partir da linha em que o contrato da aplicação entrou, também nos arquivos girados; senão não conta nada e recusa, qualquer que seja o mínimo. **Residual:** o `--force` pula a observação, e avisa | BK-CD83 |
| ST-1369 | O caminho de uma rota declarada vem escrito de outro jeito que a aplicação lê igual, e o pedido sai do contrato e dos patches virtuais da rota num conjunto `partial` | Mesma comparação do gate; o gate recusa caminho ambíguo antes do guard. **Residual:** a aplicação que trata as duas grafias como rotas diferentes recebe nas duas as regras da declarada, até a outra ser declarada | BK-G97 |
