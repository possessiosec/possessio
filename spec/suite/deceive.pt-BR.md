# `possessio-deceive`: defesa ativa por engano dentro do perímetro

[English](deceive.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-27 · implementado em `go/deceive`, desligado por padrão; ver [docs/pt-BR/roadmap.md](../../docs/pt-BR/roadmap.md). Decisão: [S-0013](adr/S-0013-deceive.pt-BR.md). O console pode chamar de "Possessed mode"; o nome técnico é `possessio-deceive`.

## 1. Por quê

O gate já sabe, com certeza, quando uma requisição vem de alguém que está atacando: um proof assinado com a chave errada, um `jti` repetido (replay), um certificado revogado, um token vinculado a outro dispositivo. Hoje ele recusa. Recusar avisa o atacante para tentar outra coisa, em velocidade máxima. Desviar esse tráfego para uma imitação convincente, que responde devagar e nunca termina, faz o atacante perder tempo e, no caso de agentes de IA, gastar tokens, enquanto aprendemos suas técnicas. Tudo isso acontece **nos nossos próprios sistemas**: nada é enviado, executado ou alterado nos sistemas do atacante.

## 2. Frameworks relacionados

| Framework | Itens | Fonte |
|---|---|---|
| MITRE D3FEND, tática Deceive | Decoy Environment (D3-DE), Connected Honeynet (D3-CHN), Decoy File (D3-DF), Decoy User Credential (D3-DUC), Decoy Session Token (D3-DST), Decoy Object ("Lure"), Decoy Network Resource | [D3FEND Deceive](https://d3fend.mitre.org/tactic/d3f:Deceive/) (**confirmado**, D3FEND 1.6.0) |
| MITRE Engage | Objetivos Expose, Affect, Elicit; atividades como Lures, Decoy Artifacts, Network Manipulation | engage.mitre.org (**não verificado**: o site recusou acesso automatizado; verificar manualmente) |

## 3. Trabalhos anteriores

| Referência | O que mostra | Uso |
|---|---|---|
| [Cloudflare, "Trapping misbehaving bots in an AI Labyrinth"](https://blog.cloudflare.com/ai-labyrinth/) (2025) | Páginas falsas geradas por IA e ligadas entre si, servidas a crawlers não autorizados | Conteúdo plausível e gerado, servido apenas ao tráfego classificado |
| [Nepenthes](https://zadzmo.org/code/nepenthes) | Páginas geradas sem fim que prendem scrapers de LLM | Paginação infinita, geração barata de texto |
| [endlessh](https://github.com/skeeto/endlessh) | Tarpit de SSH que goteja um banner sem fim | Respostas em gotejamento, custo quase zero por conexão mantida |
| [LLM Agent Honeypot](https://arxiv.org/abs/2410.13919) (2024) | Honeypot que detecta agentes LLM por prompt injection e tempo de resposta | Detectar agentes de IA e medir seu comportamento |
| [HoneyGPT](https://arxiv.org/abs/2406.01882) (2024) | Honeypot de terminal guiado por LLM que se mantém plausível | Respostas dinâmicas que resistem a fingerprinting de honeypot |
| [Mantis](https://arxiv.org/abs/2410.20911) (2024) | Decoys com prompt injection que voltam o LLM do atacante contra ele mesmo | Apenas as ideias de detecção e atraso. **Excluído**: qualquer conteúdo feito para que o agente do atacante execute ações do lado dele (hack back) |

## 4. Arquitetura

```mermaid
flowchart LR
    c["Cliente"] --> g["possessio-gate"]
    g -- "válido" --> b[("Backend real")]
    g -- "ataque de alta confiança<br/>(enforce em deceive)" --> d["possessio-deceive<br/>isolado, efêmero"]
    subgraph iso["Zona de engano (sem rota para produção)"]
        d --> gen["Gerador de dados sintéticos<br/>schema aprendido, seed por sessão"]
        d --> pol["Política adaptativa<br/>latência, profundidade, loops"]
        d --> llm["Texto LLM opcional<br/>(do nosso lado, circuit breaker de custo)"]
        d --> tel["Inteligência<br/>técnicas, JA4, tempos"]
    end
    tel -- "indicadores" --> siem["SIEM / SOC / WAF"]
```

| ID | Regra |
|---|---|
| BK-V10 | O desvio ocorre apenas no gate e apenas com sinais de alta confiança: assinatura DPoP inválida repetida, replay de `jti`, certificado revogado ou desconhecido apresentado com um token de aparência válida, token vinculado a outro dispositivo, uso de canary token, varredura de rotas inexistentes acima de um limite. Erros comuns (token expirado, desvio de relógio, primeira falha) nunca são desviados. |
| BK-V11 | Modos por rota: `off`, `monitor` (registra o que seria desviado, não desvia nada, aprende o schema), `enforce`. **Padrão `off`.** Sair de `off` exige, uma vez, o responsável e a aprovação registrada do jurídico e do SOC. A partir de `monitor`, a promoção para `enforce` é **automática** quando o critério de prontidão do BK-V16 é atendido (decisão do mantenedor, 2026-11-27); se o critério regredir, a rota volta sozinha para `monitor`. `monitor` nunca desvia sessão **nova**; a sessão já desviada antes do rebaixamento segue desviada pelo BK-V15 até `maxSession` ou até ser liberada (BK-V14); o falso positivo já libera a origem (decisão P-D, 2026-11-28). |
| BK-V12 | A zona de engano não tem credenciais, chaves, dados reais nem rota de rede para produção; o egress é bloqueado, exceto para o destino de telemetria. Cada sessão roda em um sandbox efêmero, destruído ao final. |
| BK-V13 | Limites de recursos: máximo de conexões mantidas no total e por origem, duração máxima da sessão, CPU e memória por sandbox. Ao atingir um limite, novos desvios viram recusa rápida, nunca lentidão no tráfego real (falhar em direção à recusa, não ao atendimento). |
| BK-V14 | Lista de exceções (parceiros, monitoramento, nossos próprios scanners, janelas de pentest) e reversão imediata: um operador pode liberar uma origem e a próxima requisição segue o caminho normal. |
| BK-V15 | Uma sessão desviada nunca volta ao backend real na mesma sessão, mesmo que depois envie credenciais válidas. |
| BK-V16 | Prontidão para `enforce` automático, tudo medido na última janela de `monitor` (padrão 14 dias, mínimo 7): (a) cobertura de schema: pelo menos 90 % dos endpoints observados da rota e 95 % dos seus campos aprendidos, com tipos, formatos e paginação; (b) teste de convencimento: as respostas falsas passam pelos mesmos validadores das reais (schema OpenAPI, formatos de campo, dígitos verificadores), e suas distribuições de latência e tamanho ficam dentro de uma distância configurada do tráfego real (por exemplo, estatística de Kolmogorov-Smirnov de duas amostras ≤ 0,1); (c) zero falsos positivos na janela: nenhuma origem que seria desviada foi depois comprovada legítima; (d) pelo menos N eventos de would-divert (padrão 50), para que a decisão não se baseie em ruído. |
| BK-V17 | A verificação de prontidão roda de novo todo dia; qualquer critério que falhe, um falso positivo, uma mudança de schema na API real ou uma nova versão da aplicação devolve a rota para `monitor` e dispara um alarme. Toda promoção e rebaixamento é auditado. |
| BK-V18 | Uma consulta de desvio só de leitura (`Diversion.Active`) pode rodar antes do `possessio-waf` e manda direto à zona a sessão que tem desvio em vigor; a rota da zona pula o WAF e o `ext_authz` principal. Ela nunca classifica, conta nem cria desvio (isso continua no gate, BK-V10), respeita validade, exceções, liberação e capacidade, e falha aberta para a cadeia normal (S-0027). |

## 5. Dados sintéticos com aparência da aplicação

| ID | Regra |
|---|---|
| BK-V20 | O schema das respostas falsas é aprendido a partir do documento OpenAPI da aplicação ou do formato dos campos observados em `monitor` (nomes, tipos, formatos, tamanhos, enumerações, paginação), nunca a partir dos valores dos campos. |
| BK-V21 | Os valores são sintéticos e válidos no formato (por exemplo, um CPF com dígito verificador válido que não pertence a ninguém, números de conta em uma faixa reservada, strings no estilo IBAN que falham no banco), nunca derivados de registros reais. |
| BK-V22 | A geração é determinística por sessão por meio de uma seed, de modo que o mesmo atacante veja um mundo consistente (o mesmo "cliente" duas vezes) e o honeypot seja mais difícil de identificar por fingerprinting. |
| BK-V23 | Todo objeto falso pode carregar um canary (identificador único, credencial isca ou session token conforme D3FEND DUC/DST), para que seu uso posterior em qualquer lugar seja detectado e atribuído à sessão. |

## 6. Política adaptativa: prender e depois frear

A política decide, por sessão e conforme o que o atacante faz, qual técnica aplicar a seguir. Ela começa **rápida e rica**, para que o agente se comprometa a explorar, e depois **escala** o custo à medida que o atacante insiste.

| Estágio | Sinal | Técnica | Objetivo |
|---|---|---|---|
| Hook | Primeiras requisições desviadas | Latência normal, respostas completas e plausíveis, muitos links e IDs a seguir | Fazer o agente se comprometer (Expose, Elicit) |
| Hold | O agente segue links ou pagina | Paginação infinita, nonce que sempre precisa ser renovado, enrollment que sempre pede "mais um passo", objetos falsos consistentes | Tempo (Affect) |
| Slow | O agente persiste além de N requisições ou M minutos | Latência crescente e com jitter; corpos entregues em gotejamento (bytes por segundo); erros ocasionais com nova tentativa (429, 503 com `Retry-After`) | Tempo e conexões mantidas a custo quase zero para nós |
| Burn | Agente LLM detectado (tempo, canary de prompt injection no conteúdo, padrões de requisição) | Textos e documentos plausíveis mais longos, que um agente tende a ler por inteiro; árvores de links mais profundas | Tokens gastos do lado do atacante, barato do nosso |
| Release | Limites atingidos, sessão ociosa ou circuit breaker de custo | Encerrar em silêncio ou responder um erro genérico | Manter o nosso custo limitado |

| ID | Regra |
|---|---|
| BK-V30 | A máquina de estágios e seus limiares são configuração; as respostas variam dentro de cada estágio (tempo, ordem, redação) para resistir a fingerprinting. |
| BK-V31 | O texto dinâmico é gerado **do nosso lado**, preferindo geradores baratos (templates, cadeias de Markov) e chamando um LLM apenas quando um agente LLM é detectado, sob um circuit breaker de custo por sessão, por origem e por dia. |
| BK-V32 | O conteúdo nunca contém instruções destinadas a fazer o agente do atacante executar comandos, baixar ou rodar qualquer coisa, acessar terceiros ou alterar seus próprios sistemas. Prompt injection é usada apenas como canary passivo de detecção, nunca como payload. |
| BK-V33 | Nenhuma resposta carrega malware, exploits ou links para recursos de terceiros. |

## 7. Métricas

| Métrica | Significado | Meta ou uso |
|---|---|---|
| Tempo de permanência por sessão | Tempo que o atacante passa na zona de engano | Principal medida de eficácia |
| Requisições e profundidade | Requisições e profundidade de links alcançada | Engajamento |
| Tokens estimados do atacante | Caracteres servidos a sessões classificadas como agentes LLM, convertidos em tokens | Eficácia do Burn |
| Ponto de abandono | Estágio e requisição em que o atacante desiste | Ajustar limiares |
| Canary acionado | Credencial ou objeto falso usado em outro lugar | Atribuição, alerta antecipado |
| Falsos positivos | Usuários legítimos ou parceiros desviados | **Meta zero**; cada um é um incidente |
| Nosso custo | CPU, memória, conexões e gasto com LLM por sessão e por dia | Deve ficar muito abaixo do custo do atacante |
| Razão de tempo ganho | Tempo do atacante ÷ nosso tempo de CPU | Eficiência |

| ID | Regra |
|---|---|
| BK-V40 | Essas métricas são exportadas por rota e por classe de origem, sem dados pessoais. |
| BK-V41 | Todo desvio de uma origem depois comprovada legítima abre um incidente, e a origem vai para a lista de exceções até ser revisada. |
| BK-V42 | Os indicadores (fingerprints JA4, técnicas, caminhos, tempos) vão para o SIEM, para o SOC e, após revisão, para regras de WAF. |
| BK-V43 | Sessões desviadas por sinal de alta confiança (BK-V10) podem alimentar a fábrica de patches do guard como achados no formato neutro de pentest (BK-G82, BK-G83). Uma forma de requisição (método, caminho, nomes dos parâmetros da query e dos campos de primeiro nível do corpo; valores ignorados) só vira achado quando aparece em pelo menos duas sessões desviadas distintas (configurável, nunca abaixo de duas por padrão); no máximo 20 requisições por sessão são usadas; corpos acima de 64 KiB são descartados. Um achado é candidato a patch, nunca regra por si: passa por rascunho, compilador, corpus de regressão e assinatura humana como qualquer outro (BK-G32, BK-G81). Implementado em `go/deceive/finding`. |
| BK-V44 | O que o atacante envia pode trazer credenciais roubadas ou dados pessoais de terceiros. Antes de uma requisição virar achado, cabeçalhos de credencial e de identidade (`Authorization`, `DPoP`, `Cookie`, cabeçalhos de certificado de cliente, `Possessio-Context`, chaves de API, tokens CSRF) são removidos, e uma requisição cujo alvo, corpo ou cabeçalhos restantes pareçam segredo (heurística do BK-T21) é descartada e contada, nunca mascarada. Achados citam o motivo do desvio e um hash da forma, nunca o pseudônimo da sessão. |

## 8. Critérios de aceitação

1. Com `deceive` em `off` (padrão), o gate se comporta exatamente como antes (BK-V11).
2. Em `monitor`, nada é desviado e a contagem de would-divert é reportada; quando todos os critérios de prontidão são atendidos, a rota passa para `enforce` sozinha, e volta para `monitor` quando um falha (BK-V11, BK-V16, BK-V17).
3. Um token expirado ou uma primeira falha de desvio de relógio nunca é desviado (BK-V10).
4. A partir da zona de engano, nenhuma conexão com produção, credenciais ou a internet é bem-sucedida (BK-V12).
5. No limite de conexões mantidas, novos desvios recebem recusa rápida e a latência do tráfego real não muda (BK-V13).
6. Duas requisições da mesma sessão veem o mesmo cliente falso (BK-V22).
7. O circuit breaker de custo do LLM interrompe a geração no limite e a sessão volta aos templates (BK-V31).
8. Uma revisão de conteúdo não encontra nenhuma instrução voltada a executar algo do lado do atacante (BK-V32).
9. Uma forma vista em uma única sessão desviada nunca vira achado; a mesma forma em duas sessões vira um achado sem cabeçalho de credencial nem valor com cara de segredo (BK-V43, BK-V44).
