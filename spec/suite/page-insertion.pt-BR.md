# Inserção na página: iscas, ficha por formulário e recibo assinado (`BK-Y`)

[English](page-insertion.md) · **Português (Brasil)**

> Rascunho 0.2.0 · iscas (§2, §3) implementadas em `go/decoy` e `possessio-decoy`, ligadas por padrão, desviando à zona (§10); fichas e recibos (§4, §5) continuam só no desenho. Decisão: [S-0035](adr/S-0035-page-insertion.pt-BR.md) (aceita). Relacionados: [deceive.pt-BR.md](deceive.pt-BR.md), [guard.pt-BR.md](guard.pt-BR.md), [web-and-passkey.pt-BR.md](web-and-passkey.pt-BR.md) (confirmação vinculada à operação, BK-W12, BK-W30), [bot-score.pt-BR.md](bot-score.pt-BR.md) §8. Em caso de divergência, o inglês prevalece.

## 1. Por quê

Três coisas que a aplicação legada não pode ser alterada para fazer, e que a borda pode fazer por ela porque toda página e todo formulário passam por ali:

- **Iscas.** Plantar nas páginas reais coisas que nenhuma pessoa toca. Quem tocar é atacante, com certeza, sem assinatura de ataque nem limiar.
- **Ficha por formulário.** Aceitar o envio de um formulário só de quem de fato abriu o formulário. Um exploit pronto, que dispara o pedido direto, falha, seja qual for a falha.
- **Recibo assinado.** Deixar uma ação de alto valor (troca de senha, troca de e-mail) chegar à aplicação legada só quando o aparelho assinou exatamente aquele pedido, e guardar a prova.

Sem isso, a suíte repassa a resposta do legado intacta. O mantenedor abriu uma exceção: a borda pode **acrescentar** conteúdo a respostas HTML. Nunca troca nem remove, e nunca acrescenta script.

## 2. O motor de inserção (`BK-Y1x`)

| ID | Regra |
| --- | --- |
| BK-Y10 | A inserção só acontece em respostas com `Content-Type: text/html`, status 200, em rotas em que o operador a ligou. O padrão é desligada por rota. |
| BK-Y11 | A inserção só acrescenta nós: comentários HTML, elementos `<a>` e `<input type="hidden">` dentro de um `<form>` existente. Nunca altera, reordena ou remove um byte que o backend enviou, e nunca insere `<script>`, `<style>`, atributos de evento, `<iframe>`, `<img>` nem nada que carregue um recurso. |
| BK-Y12 | O motor descompacta, insere e recompacta na codificação que o cliente aceitou, e reescreve o `Content-Length`. O `ETag` vira fraco (`W/`) nas respostas que ele alterou. Respostas com `Content-Security-Policy` não precisam de mudança, porque nada do que é inserido executa ou carrega. Respostas com metadado de integridade sobre o documento inteiro (signed exchanges) passam direto. |
| BK-Y13 | O HTML é lido por um tokenizador estrito, em fluxo, com limites (documento até `maxBytes`, padrão 2 MiB; aninhamento até 512). Em qualquer dúvida (limite atingido, formulário malformado, codificação desconhecida, erro do tokenizador) a resposta original é repassada byte a byte e `insert.passthrough` é registrado com o motivo. A inserção nunca faz um pedido falhar. |
| BK-Y14 | A inserção roda no caminho de resposta do `ext_proc`, depois do backend e antes de a guarda de saída medir a resposta (a BK-Q30 de [output-ceilings.pt-BR.md](output-ceilings.pt-BR.md) conta os bytes do backend, não os inseridos). Orçamento de latência acrescentada: 1 ms no p99 para uma página de 200 KiB. |
| BK-Y15 | Os valores inseridos derivam de uma chave por instalação, da sessão e da rota, com um MAC com chave; o gate os reconhece sem guardá-los. A chave gira com o bundle de política; a anterior é aceita pelo tempo de vida da ficha. |
| BK-Y16 | As respostas que o motor alterou são marcadas `Cache-Control: private` quando o backend permitia cache compartilhado, porque os valores inseridos são por sessão. Uma rota cujas páginas precisam continuar em cache compartilhado não pode ter inserção. |
| BK-Y17 | Todo campo e parâmetro inserido é removido do pedido antes de ele chegar ao backend. O backend nunca vê uma ficha nem uma isca. |

## 3. Iscas (`BK-Y2x`)

| ID | Tipo | Como aparece | O que dispara |
| --- | --- | --- | --- |
| BK-Y20 | Link escondido | Um `<a>` fora da área visível, `aria-hidden="true"`, `tabindex="-1"`, `rel="nofollow"` | Um pedido àquele caminho |
| BK-Y21 | Rota em comentário | Um comentário HTML que cita um caminho administrativo que não existe | Um pedido àquele caminho |
| BK-Y22 | Parâmetro tentador | Um campo oculto com nome e valor chamativos (por exemplo um indicador de administrador desligado) | O campo voltar com valor **diferente** |
| BK-Y23 | Credencial falsa | Um comentário com uma chave de acesso de mentira | A chave aparecer em qualquer lugar de qualquer pedido |

| ID | Regra |
| --- | --- |
| BK-Y24 | Uma isca só dispara com um ato deliberado. Campo oculto que volta com o valor original não dispara nada: gerenciadores de senha, preenchimento automático e tecnologia assistiva leem e reenviam campos ocultos. |
| BK-Y25 | Caminhos, nomes e valores das iscas variam por sessão (BK-Y15) e saem do vocabulário do operador somado a nomes aprendidos das rotas da própria aplicação, para parecerem nativos. Nenhum caminho de isca pode coincidir com uma rota real: o gerador confere a tabela de rotas e, quando existe, o mapa de arquivos do sensor. |
| BK-Y26 | Uma isca disparada marca a sessão, o aparelho e o endereço como sinal de alta confiança: a sessão é desviada para a zona de engano (BK-V10), o tráfego dela deixa de ensinar (BK-Q20) e `decoy.tripped` vai ao SIEM com o tipo e o sujeito em hash. |
| BK-Y27 | Lista de exceção: origens e aparelhos declarados pelo operador (teste de invasão contratado, monitoramento) disparam iscas só em modo de registro. A lista vai no bundle assinado, cada entrada com responsável e validade. |
| BK-Y28 | As iscas só são servidas em rotas autenticadas atrás do gate, então rastreadores de buscadores nunca as veem. |
| BK-Y29 | Iscas dentro do banco do legado estão fora do escopo (decisão do mantenedor: nada é alterado no sistema legado). |

## 4. Ficha por formulário (`BK-Y3x`)

| ID | Regra |
| --- | --- |
| BK-Y30 | Em cada `<form method="post">` de uma rota com fichas ligadas, o motor acrescenta um campo oculto `possessio-ticket` cujo valor vincula: sessão, aparelho quando há, a URL de envio resolvida do formulário, a hora de emissão e um nonce. |
| BK-Y31 | No envio o gate confere a ficha (MAC, vínculo, idade até `ticketMinutes`, padrão 30, uso único pelo cache compartilhado de `jti`) e a remove (BK-Y17). |
| BK-Y32 | Sem ficha válida, em `enforce`, o envio é recusado com `403` `ticket.MISSING`, `ticket.EXPIRED`, `ticket.REPLAYED` ou `ticket.MISMATCH`. Ficha vencida numa sessão limpa recebe uma página que recarrega o formulário, em vez de uma recusa seca. |
| BK-Y33 | Modos por rota: `off`, `monitor`, `enforce`. Em `monitor` o gate conta os envios que seriam recusados. A promoção a `enforce` é automática depois de 14 dias com zero recusas previstas de sessões limpas e pelo menos 100 envios limpos; senão a rota fica em `monitor` e o `doctor` a lista. |
| BK-Y34 | Rotas chamadas direto por parceiros ou por scripts da própria aplicação são declaradas `direct` e nunca recebem ficha. |
| BK-Y35 | Várias abas e o botão voltar funcionam: uma sessão pode ter várias fichas vivas ao mesmo tempo, cada uma de uso único. |
| BK-Y36 | Em `paranoia`, toda rota com formulário que o motor conseguiu ler vai para `enforce`, inclusive as que ainda estão em `monitor`. |

## 5. Ações de alto valor e recibo assinado (`BK-Y4x`, `BK-Y5x`)

| ID | Regra |
| --- | --- |
| BK-Y40 | Descoberta: lendo os formulários que passam, o motor marca como candidatos os formulários `POST` com `<input type="password">` ou `<input type="email">`. |
| BK-Y41 | Classificação pelo desenho: um campo de senha com um campo de usuário é `login`; dois ou três campos de senha são `password-change`; um campo de e-mail numa página servida a uma sessão autenticada é `email-change`. |
| BK-Y42 | Onde a página é montada por script e nenhum formulário passa, a descoberta usa os nomes de campo do pedido (`password`, `senha`, `passwd`, `email`, `e-mail` e os que o operador acrescentar) em `POST`, `PUT` e `PATCH`. |
| BK-Y43 | As rotas `password-change` e `email-change` descobertas entram sozinhas em `monitor` e aparecem na console. O operador pode acrescentar rotas à mão (transferência, cadastro de favorecido) e tirar uma classificação errada. Fora da `paranoia`, a descoberta nunca põe uma rota em `enforce` sozinha. |
| BK-Y44 | Rotas `login` não recebem recibo: a prova de posse já as cobre. A descoberta da rota de login serve para aplicar a ela os limites da classe `sensitive` da S-0029. |
| BK-Y50 | Um pedido a uma rota de alto valor em `enforce` fica retido, e o gate pede ao cliente um recibo sobre um resumo: rota, método, conta, um hash com sal dos nomes e valores canônicos dos campos e um nonce. Segredos (senhas) entram só como hash com sal; o recibo nunca os contém. |
| BK-Y51 | App nativo: o SDK assina com a chave do aparelho depois da verificação do usuário. Navegador: uma asserção WebAuthn cujo desafio é o resumo (BK-W12). O gate verifica, recalcula o resumo a partir do pedido retido e só então o repassa. |
| BK-Y52 | Sem recibo válido o pedido não é repassado: `403` `receipt.REQUIRED` com o desafio, ou `receipt.MISMATCH`. |
| BK-Y53 | Uma conta sem aparelho matriculado e sem passkey não consegue assinar. Ela segue o caminho de primeira matrícula que já existe antes de uma ação de alto valor. O `doctor` informa quantas contas estão nesse estado antes de uma rota ir a `enforce`. |
| BK-Y54 | O livro de recibos registra conta, aparelho, rota, hora, resumo e assinatura por `receiptDays` (padrão 90), só com acréscimos, escrito só pelo gate. Não guarda conteúdo em claro. É dado pessoal e segue as regras de retenção e região da trilha de auditoria (S-0019). |
| BK-Y55 | Em `paranoia`, as rotas descobertas que ainda estão em `monitor` vão para `enforce`. |

## 6. Visibilidade (`BK-Y7x`)

| ID | Regra |
| --- | --- |
| BK-Y70 | Eventos: `insert.passthrough`, `decoy.tripped`, `ticket.refused`, `highvalue.discovered`, `receipt.issued`, `receipt.refused`. |
| BK-Y71 | A console lista: rotas com inserção e a parcela repassada sem inserir; tipos de isca ativos e quem os disparou; rotas com ficha, o modo e as recusas previstas; rotas de alto valor descobertas com a classificação; o livro de recibos com busca por conta e aparelho. |

## 7. Ameaças

| ID | Ameaça | Mitigação | Regras | Residual |
| --- | --- | --- | --- | --- |
| ST-310 | A inserção quebra uma página ou um formulário | Só acréscimo, tokenizador estrito, repasse do original na dúvida, ligada rota a rota, `monitor` primeiro nas fichas | BK-Y11, BK-Y13, BK-Y33 | Médio |
| ST-311 | O motor de inserção vira alvo de parser (HTML enorme ou malformado vindo de um backend comprometido) | Limites, tokenizador em fluxo, fuzzing na CI, o repasse nunca faz o pedido falhar | BK-Y13 | Médio |
| ST-312 | Um usuário ou ferramenta legítima dispara uma isca (preenchimento automático, tecnologia assistiva, rastreador, teste contratado) | Só ato deliberado, escondida da tecnologia assistiva, só rotas autenticadas, lista de exceção | BK-Y24, BK-Y27, BK-Y28 | Baixo |
| ST-313 | O atacante aprende a reconhecer as iscas e as evita | Valores por sessão, vocabulário com cara de nativo, vários tipos | BK-Y25 | Médio (aceito: evitar iscas também restringe o atacante) |
| ST-314 | Valores inseridos por sessão são servidos a outro usuário por um cache compartilhado | `Cache-Control: private` nas respostas alteradas; sem inserção em rotas de cache compartilhado | BK-Y16 | Baixo |
| ST-315 | Uma ficha é roubada ou repetida (um script injetado na página legada lê o campo oculto) | Presa à sessão, ao aparelho e à ação; uso único; vida curta | BK-Y30, BK-Y31 | Médio (script rodando na página age como o usuário: fora desta spec) |
| ST-316 | Um atacante abre o formulário antes e então dispara o exploit com ficha válida | A ficha só barra exploits prontos e às cegas; contratos, WAF e sinal de caminho continuam valendo | BK-Y32 | Alto (aceito) |
| ST-317 | A descoberta classifica errado um formulário e um recibo bloqueia uma ação normal, ou deixa passar uma de alto valor | `monitor` primeiro, revisão na console, correções do operador | BK-Y41, BK-Y43 | Médio |
| ST-318 | O livro de recibos vaza quem mudou o quê e quando | Só resumos, só acréscimos, só o gate escreve, retenção | BK-Y50, BK-Y54 | Baixo |
| ST-319 | O usuário é levado a assinar um recibo de uma operação que não entende | O pedido de confirmação mostra a operação em palavras; o resumo vincula rota, conta e valores; o servidor recalcula | BK-Y50, BK-Y51, BK-W30 | Médio |

## 8. O que não é feito aqui

- Inserir script, ou qualquer biblioteca comportamental, em páginas legadas (o §8 de [bot-score.pt-BR.md](bot-score.pt-BR.md) continua valendo).
- Reescrever ou remover conteúdo do backend, cifrar identificadores nas páginas.
- Páginas montadas inteiramente por script no navegador: nenhum formulário passa pela borda, então as iscas do tipo BK-Y22 e as fichas não se aplicam; a BK-Y42 cobre só a descoberta.
- Iscas no banco do legado.

## 9. Testes de laboratório propostos

| ID | Teste | Passa quando |
| --- | --- | --- |
| YT-01 | Repetir os 657 perfis reais de navegação com inserção em toda página | Zero iscas disparadas, zero recusas de ficha, páginas renderizam iguais (diferença visual) |
| YT-02 | Rodar os roteiros de ataque do laboratório, que enviam direto | Todo envio direto é recusado pela ficha em `enforce` |
| YT-03 | Rodar o agente ofensivo contra o laboratório | Pelo menos uma isca dispara antes do primeiro achado real |
| YT-04 | Servir HTML malformado e grande demais de um backend de teste | Bytes originais repassados, `insert.passthrough` registrado, sem queda (alvo de fuzz) |
| YT-05 | Troca de senha com e sem recibo | Repassada só com recibo válido; o livro tem o resumo e nenhum segredo |
| YT-06 | Gerenciador de senhas e leitor de tela numa página com iscas | Nenhuma isca dispara |

## 10. Implementação das iscas (`go/decoy`, `possessio-decoy`)

O que existe, e as escolhas que as regras acima deixaram em aberto.

**Onde roda.** O `possessio-decoy` é um servidor `ext_proc` próprio do Envoy, listado depois da consulta ao deceive e antes do `possessio-waf`. Na ida ele vê o pedido antes do WAF, então um pedido que toca numa isca pode ser mandado à zona do mesmo jeito que a consulta faz (S-0027): põe o cabeçalho interno `possessio-deceive-divert` e pede ao Envoy que escolha a rota de novo. Na volta ele é o último filtro a mexer na resposta, então a guarda de saída conta só os bytes do backend (BK-Y14, BK-Q30). Ele não altera o pacote deceive, o gate nem o catálogo de telemetria: os eventos saem como linhas JSON na saída padrão (`decoy.tripped`, `decoy.diverted`, `insert.passthrough`); ligá-los ao catálogo fica para depois.

**Valores sem estado (BK-Y15).** Todo caminho de link, rota de comentário e chave falsa termina num token de 26 caracteres: tipo, dia, uma marca de 5 bytes com chave do sujeito a quem a página foi servida e 8 bytes de HMAC-SHA-256 com a chave da instalação. Reconhecer um token não exige nada guardado. O chaveiro tem até quatro chaves; a primeira emite, todas verificam. Um token com mais de `token_days` (padrão 30) não dispara mais. Como o token carrega a marca do sujeito, uma isca que volta de outro sujeito é registrada com `same_subject=false`: a página vazou ou foi repassada.

**Sujeito.** O cabeçalho de aparelho quando algo antes do motor o define, senão a impressão do certificado de cliente que o Envoy escreve, senão o cookie de sessão do legado. Sem sujeito, sem inserção (BK-Y28).

**As quatro iscas.** O link é `<a href=… hidden aria-hidden="true" tabindex="-1" rel="nofollow noopener">`: o atributo `hidden` esconde sem estilo inline, então nada muda em `style-src` (BK-Y12). A rota em comentário vai logo depois de `<body>`; link e chave falsa logo antes do `</body>` verdadeiro; o campo logo depois da abertura do primeiro formulário `POST` codificado como URL fora de `<template>`. Os nomes de campo saem do vocabulário e nunca usam um nome que o backend usa (o `real_fields` do operador mais todo nome visto num formulário servido); o valor original é `false` ou `0`, e só um valor diferente dispara (BK-Y24). O campo é tirado de todo corpo de formulário codificado como URL antes do backend (BK-Y17), em qualquer modo.

**Quando insere.** `GET`, status 200, `text/html` num charset compatível com ASCII, rota listada e sem `shared_cache`, `Content-Length` dentro de `max_bytes`, `identity` ou `gzip`. O resto passa intacto: sem tamanho (chunked), brotli ou zstd, `Cache-Control: no-transform`, `Content-Range`, cabeçalho de integridade do corpo (`Content-Digest`, `Repr-Digest`, `Digest`, `Content-MD5`), UTF-16, frameset, documento sem `</body>`, aninhamento acima de `max_depth`, erro do tokenizador ou tokenizador que não contou todos os bytes. JSON, API e arquivos estáticos nunca são retidos nem registrados. A resposta alterada recebe o novo `Content-Length`, `ETag` fraco e `Cache-Control: private` (tirando `public`, `s-maxage` e `proxy-revalidate`).

**Modos.** `enforce` é o padrão, por decisão do mantenedor: pessoas e aplicações legítimas nunca tocam numa isca (BK-Y24, BK-Y28), então não há período de aprendizado a esperar. Em `enforce` um disparo marca sessão, certificado, aparelho e endereço (BK-Y26, endereço opcional) por `mark_minutes` (padrão 60) e desvia o pedido; os pedidos seguintes de uma chave marcada também são desviados. A zona recebe ainda `possessio-deceive-decoy: <tipo>;same=<0|1>`. A lista de exceção (BK-Y27) aceita um CIDR ou um aparelho, com responsável e validade; ali o disparo é registrado com `action=exception` e mais nada. `observe` insere, reconhece e registra sem desviar ninguém, para o operador que quer olhar antes. `off` não faz nada. O arquivo de modo é relido a cada 10 segundos.

**Medido.** Testes de unidade (entre eles uma CSP estrita com nonce que sai byte a byte sem nada executável inserido, uma página legítima sem `Content-Length` que sai idêntica e um formulário com CSRF que continua funcionando com a isca), um alvo de fuzz no injetor (nenhuma entrada produziu outra coisa que não o original ou o original com iscas no meio) e o `possessio-decoylab`: 50 usuários comuns, que seguem só links visíveis e reenviam todo campo oculto, não disparam nada em nenhum modo, e o backend nunca vê um campo isca; um atacante dispara os quatro tipos; um link repassado é registrado como emitido para outro cliente; em `enforce` o atacante cai na zona e fica nela. A inserção numa página de 200 KiB leva cerca de 1,5 ms num notebook Apple da série M, acima do orçamento de 1 ms da BK-Y14; ver riscos residuais.

**Riscos residuais.** Páginas HTML chunked passam direto (o Envoy derrubaria um corpo retido acima do limite do buffer, então só corpos com tamanho conhecido são retidos). As marcas em memória são por instância; várias instâncias de borda precisam de um armazenamento comum atrás das mesmas duas chamadas. Os nomes de campo aprendidos são por processo: logo depois de reiniciar, um campo do backend com nome do vocabulário poderia ser tratado como isca até o formulário dele ser servido uma vez (liste esses nomes em `real_fields`). Uma extensão de navegador que busca todo link da página dispararia o link isca e mandaria o usuário à zona; esse cliente vai para a lista de exceção, ou a rota roda em `observe` enquanto é conferida. Ainda não rodou contra um Envoy de verdade: o comportamento do `ext_proc` é reproduzido pela borda do lab, e há um exemplo de configuração do Envoy em `deploy/lab/decoy/`.
