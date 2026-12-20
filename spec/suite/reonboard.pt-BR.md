# Re-onboarding com passkey para aplicações legadas sem MFA, e a postura `paranoia`

[English](reonboard.md) · **Português (Brasil)**

> Rascunho 0.2.0 · 2026-11-29 · implementado em Go em `go/reonboard` e ligado ao gate (§12). Decisão: [S-0018](adr/S-0018-reonboard.pt-BR.md) (**proposta**). Parte de [web-and-passkey.pt-BR.md](web-and-passkey.pt-BR.md) (`BK-W10+`, `BK-D10+`), [guard.pt-BR.md](guard.pt-BR.md), [sensor.pt-BR.md](sensor.pt-BR.md), [control-plane-sync.pt-BR.md](control-plane-sync.pt-BR.md) e [../passkey-and-dbsc.pt-BR.md](../passkey-and-dbsc.pt-BR.md). Regras `BK-O10..O94`, testes `OT-01..OT-46`, ameaças ST-118..ST-135, ST-260..ST-262 e ST-850..ST-859. Em caso de divergência, vale o inglês.

## 1. Por quê

Uma aplicação web legada sob credential stuffing ou tomada de conta muitas vezes não tem MFA e não pode ser alterada para ter. O mantenedor pediu um jeito de pôr um fator forte na frente dela, por fora: quando a implantação está na postura `paranoia`, todos os bloqueios sobem, o navegador precisa suportar DBSC, toda conta passa por um novo onboarding com passkey, o administrador escolhe o relay de e-mail que manda a confirmação e só **depois** do login com passkey a pessoa loga na aplicação legada. O Possessio então observa qual passkey corresponde a qual login legado bem-sucedido e exige a passkey de novo quando a relação parece errada (uma passkey tentando várias contas, por exemplo).

Em resumo, é um proxy autenticador com MFA resistente a phishing na frente de uma aplicação que não tem nenhum. A ideia é defensável; a revisão abaixo corrige os quatro pontos em que a primeira versão era frágil.

## 2. Revisão adversarial do conceito

| Ideia como proposta | Problema | Ajuste nesta spec |
|---|---|---|
| Refazer o onboarding de toda conta com passkey quando sob ataque | O atacante que já tem a senha, e muitas vezes o e-mail, matricula uma passkey antes da vítima e "lava" a conta | Matrícula antecipada oferecida na postura `normal` (§5.1); a primeira matrícula exige login legado válido **e** código digitado vindo do e-mail; o endereço vem só do diretório legado; aviso aos endereços cadastrados; fila de revisão para contas de alto valor; uma época do ataque que reverifica passkeys matriculadas durante o ataque (BK-O14, BK-O20..O27) |
| Confirmar por link enviado por e-mail | Treina o usuário a clicar em link de e-mail justamente enquanto o phishing está ativo | Código digitado no próprio fluxo, nenhum link que autentique em nenhuma mensagem; relay escolhido pelo administrador, com SPF, DKIM e DMARC verificados (BK-O30..O35) |
| DBSC obrigatório | Hoje o suporte **provável** é principalmente Chrome e Edge no desktop; os outros ficam de fora | o DBSC é **obrigatório para o navegador por padrão**, também no `normal`, e um navegador sem ele recebe uma página clara de "navegador não suportado" servida pela Possessio antes de digitar qualquer credencial, pedindo para atualizar ou trocar de navegador. O administrador pode desligar a exigência, o que é afrouxar e exige a segunda assinatura; em `paranoia`, e com um aparelho, uma conta, é obrigatório de qualquer forma (BK-O70..O75) |
| Um segundo login na aplicação legada depois da passkey | Atrito, e o cookie legado continua roubável | O segundo login continua (a aplicação mantém a própria sessão), mas o gate prende o cookie da aplicação à sessão da passkey e à chave DBSC dela e recusa o cookie em qualquer outro lugar (BK-O40..O46) |
| Aprender passkey ↔ login N-N por padrão | N-N por padrão deixa uma passkey roubada alcançar muitas contas | Padrão 1 passkey → 1 conta e 1 conta → até 5 passkeys; N-N por grupo de contas no painel, afrouxar com duas assinaturas (BK-O50..O55) |

## 3. Posturas

A postura é definida por aplicação protegida no bundle assinado (BK-R11). Não é um modo de rota: os modos de rota (`off`, `monitor`, `enforce`, S-0003) continuam, e a `paranoia` só os aperta.

| | `normal` (padrão) | `paranoia` |
|---|---|---|
| Modos de rota | Como configurados, com validade (S-0003) | Toda rota protegida em `enforce`; `monitor` e `off` ignorados enquanto ativa, exceto os caminhos públicos declarados (BK-O16) |
| Passkey | Oferecida depois do login legado (matrícula antecipada), nunca exigida pela postura | Exigida antes de o formulário de login legado ser repassado |
| DBSC | Quando o navegador suporta | Obrigatório; navegadores sem suporte recebem a página de navegador não suportado |
| Sessão legada sem sessão de passkey | Aceita, a não ser que já esteja vinculada (anti-downgrade BK-X3) | Recusada |
| Guard | Contratos e patches seguem os próprios modos | Contratos e patches que só restringem em `monitor` vão para `enforce`; apertos aprendidos com prontidão são promovidos |
| Coraza/CRS (BK-G15) | Modo próprio | `enforce`, no paranoia level do CRS definido para a postura (padrão PL2) |
| Política de correlação | Modo próprio (padrão `enforce`) | `enforce` |
| Deception (S-0013) | Sem mudança | Sem mudança (tem a própria aprovação jurídica) |
| Fence (S-0017) | Sem mudança | Sem mudança; um bypass detectado abre uma proposta, nunca um bloqueio automático |

## 4. Arquitetura

```mermaid
flowchart LR
    b["Navegador"] --> px["Proxy (Envoy)<br/>Coraza/CRS"]
    app["App nativo<br/>(SDK Possessio)"] --> px
    px --> g["possessio-gate<br/>postura · RP passkey · DBSC<br/>correlação · guard"]
    g --> w["Aplicação web legada"]
    g -- "leitura" --> reg[("Registro<br/>credenciais · arestas")]
    en["possessio-enroll<br/>(escritor único)"] --> reg
    g -- "matrícula / vínculo" --> en
    en -- "consulta (só leitura)" --> dir[("Diretório de contas<br/>da aplicação legada")]
    en -- "código · aviso" --> relay["Relay de e-mail<br/>escolhido pelo admin"]
    cp["Plano de controle<br/>(painel ou substituto aberto)"] -- "bundle assinado" --> g
    s["possessio-sensor"] -. "sinais" .-> cp
    cp -. "fila de revisão · postura" .- op["Operadores"]
```

- O **gate** hospeda o relying party WebAuthn da aplicação (`/.possessio/passkey/*`) e as páginas de onboarding (`/.possessio/onboard/*`), termina o DBSC como na S-0009, vincula sessões e aplica a política de correlação. Onde fica o RP é a variante 1 da S-0018: no gate com biblioteca WebAuthn dedicada (1A, aceita em 2026-11-29); o Keycloak (1B) não foi escolhido.
- O **`possessio-enroll`** continua o escritor único (S-0006): guarda credenciais de passkey e arestas de correlação, envia códigos e avisos e é o único componente que lê o diretório de contas.
- O **diretório de contas** é um adaptador só leitura que o cliente fornece: uma view de banco, LDAP ou uma API da aplicação legada, que devolve, por identificador de login, o e-mail cadastrado, quando ele mudou pela última vez (se souber), um endereço anterior (se souber), se a conta está desativada e se é de alto valor.
- O **painel** (console comercial, S-0008) só assina mudanças de postura, escolhe o relay, edita políticas e trabalha a fila de revisão. Toda decisão está no gate aberto. O repositório aberto traz os comandos substitutos `possessio reonboard posture|relay|policy|review` na CLI (só especificação).

## 5. Fluxos

### 5.1 Matrícula antecipada (`normal`)

Depois de um login legado bem-sucedido, o gate mostra uma tela intermediária oferecendo uma passkey (pode pular, no máximo uma vez a cada 7 dias por conta). Aceitar segue os passos da §5.2 a partir do código por e-mail, porque o login legado acabou de acontecer neste navegador. O objetivo é que a `paranoia` encontre a maioria das contas ativas já matriculada antes de um ataque.

### 5.2 Primeira matrícula em `paranoia`

```mermaid
sequenceDiagram
    participant B as Navegador
    participant G as possessio-gate
    participant W as Aplicação legada
    participant E as possessio-enroll
    participant D as Diretório de contas
    participant R as Relay de e-mail
    B->>G: GET /.possessio/onboard
    G-->>B: página + registro DBSC (sessão pré-autenticação)
    B->>G: registro DBSC (nova chave do navegador)
    Note over B,G: sem registro DBSC na janela → página de navegador não suportado, nenhuma credencial digitada (BK-O72)
    B->>G: POST credenciais legadas (rota de onboarding)
    G->>W: repassa como o login da aplicação
    W-->>G: 302 + Set-Cookie (sucesso) ou falha
    G->>G: remove Set-Cookie, encerra a sessão da aplicação
    G-->>B: mesma resposta em todos os casos ("se os dados estiverem certos, enviamos um código")
    G->>E: sucesso: inicia matrícula(conta, id do onboarding, jkt DBSC)
    E->>D: consulta(login) → e-mail cadastrado, data da troca, alto valor
    E->>R: código de 8 dígitos para o e-mail cadastrado
    B->>G: POST código
    G->>E: verifica(código, id do onboarding, jkt DBSC)
    B->>G: registro WebAuthn (UV obrigatório)
    G->>E: guarda credencial + aresta(credencial, conta)
    E->>R: aviso ao(s) endereço(s) cadastrado(s)
    Note over E: alto valor ou e-mail trocado há pouco → retida para revisão (BK-O23, BK-O24)
    G-->>B: passkey pronta, faça login
```

### 5.3 Login do dia a dia em `paranoia`

```mermaid
sequenceDiagram
    participant B as Navegador
    participant G as possessio-gate
    participant W as Aplicação legada
    B->>G: GET /login
    G-->>B: página de passkey (sessão pré-autenticação presa ao DBSC)
    B->>G: asserção WebAuthn (UV)
    G-->>B: sessão de passkey __Host-pk (presa à chave DBSC)
    B->>G: POST /login (credenciais legadas) + __Host-pk + cookie DBSC
    G->>G: conta = pseudônimo(campo de login); política(credencial, conta)?
    alt fora da política
        G-->>B: recusado; credencial suspensa; sinal S1
    else permitido
        G->>W: repassa
        W-->>G: 302 + Set-Cookie app_session
        G->>G: vincula hash(app_session) ↔ sessão de passkey ↔ credencial ↔ conta
        G-->>B: 302 + app_session
    end
    B->>G: GET /account (app_session + __Host-pk + cookie DBSC)
    G->>W: repassa + Possessio-Context
```

### 5.4 Novo desafio

Diante de um sinal de suspeita (§6.6), o gate encerra a sessão de passkey da conta envolvida e pede uma nova asserção com verificação do usuário: redirecionamento para `/.possessio/passkey/verify` em páginas, `401` com `error="insufficient_user_authentication"` (RFC 9470) em chamadas de API. Um sinal repetido também pede um código por e-mail.

## 6. Regras

### 6.1 Postura (`BK-O1x`)

| ID | Regra |
|---|---|
| BK-O10 | A postura é `normal` (padrão) ou `paranoia`, por aplicação protegida, definida só no bundle assinado (BK-R11). Nenhum cliente, cabeçalho ou campo de requisição pode escolhê-la ou sinalizá-la. |
| BK-O11 | `paranoia` só aperta. Entrar nela é apertar (uma assinatura, BK-R14); sair é afrouxar e exige a segunda assinatura local (regra de duas pessoas, BK-R14). |
| BK-O11a | Afrouxar pede sempre a segunda assinatura local, também com o estado aplicado e o bundle em `paranoia`. O administrador sozinho aperta tudo durante um ataque, mas não afrouxa nada. O `underAttackLoosening` do piso local só aceita `two`; `one` torna o piso inválido. Toda mudança aplicada em `paranoia` vai ao SIEM como alarme (`cpsync.applied` com `under_attack`). Fecha o risco registrado como ST-382 (dois bundles assinados só pela chave de controle: entrar em `paranoia` e depois afrouxar). |
| BK-O12 | Só um operador liga (variante 2A da S-0018, aceita): como escolha no wizard de instalação (`possessio init`, gravada no primeiro bundle) ou pela ação **"estou sob ataque"** do painel, que assina um bundle entrando em `paranoia`. Sinais do guard, do Coraza, do sensor e da deception abrem uma proposta no painel com as evidências e podem destacar essa ação; nunca trocam a postura. |
| BK-O13 | Enquanto a `paranoia` está ativa, o gate aplica a tabela da §3: toda rota protegida em `enforce`; contratos do guard e patches que só restringem em `monitor` passam a `enforce`; apertos aprendidos com prontidão são promovidos; Coraza em `enforce` no nível CRS da postura. O rebaixamento automático do guard em pico de recusas continua valendo para apertos aprendidos e gera alarme. |
| BK-O14 | Ligar fixa uma **época do ataque**: `epoch_start` = hora em que ligou menos uma janela de retroação (padrão 14 dias). Uma passkey registrada antes de `epoch_start`, sem sinal aberto, continua ativa. Uma registrada depois é reverificada com código por e-mail no próximo uso. Toda sessão legada não vinculada a uma sessão de passkey deixa de ser aceita ao ligar. |
| BK-O15 | A `paranoia` tem dono e data de revisão (≤ 30 dias). Nunca expira sozinha, porque expirar seria afrouxar; a data de revisão gera alarmes até alguém renovar ou sair da postura com duas assinaturas. |
| BK-O16 | Caminhos públicos (arquivos estáticos, health, os endpoints de onboarding e de passkey, páginas públicas declaradas) ficam listados na configuração. Todo o resto é protegido; um caminho não listado é protegido. |
| BK-O17 | Antes de ligar, o painel (ou o `doctor`) mostra a prontidão: parcela das contas ativas nos últimos 30 dias que já têm passkey, parcela das sessões em navegadores que completaram o DBSC, resultado da verificação do relay (BK-O33). Informa, não bloqueia. |
| BK-O18 | A postura (`policy.posture`, com `lookbackDays` e `crsLevel`) e a política de aparelho (`policy.reonboard`: `cardinality`, `maxPasskeysPerAccount`, `maxAccountsPerPasskey`, `deviceLock`, `dbsc`, `mode`) vêm no bundle assinado do plano de controle. O sync conta todo afrouxamento (sair da `paranoia`, nível do CRS menor, cardinalidade mais frouxa, tetos maiores, regra do aparelho mais frouxa, DBSC desligado, modo mais frouxo) e pede a segunda assinatura local; o motor confere de novo com os mesmos assinantes, então uma falha do sync sozinha nunca afrouxa. Membro ausente vale o padrão. Antes do primeiro bundle, a configuração local é o parâmetro administrativo, assinada como `local`. Um bundle retido no reinício reaplica só a postura. Os grupos de contas compartilhadas nunca viajam no bundle (são pseudônimos de conta) e ficam locais. |

### 6.2 Matrícula (`BK-O2x`)

| ID | Regra |
|---|---|
| BK-O20 | Matrícula antecipada no `normal`: oferecida depois de um login legado bem-sucedido no mesmo navegador; exige essa sessão legada e um código por e-mail (BK-O30). A mesma força da `paranoia`, para que uma passkey matriculada durante um ataque não percebido não seja mais fácil. |
| BK-O21 | Primeira matrícula em `paranoia`: sessão de onboarding presa ao DBSC → credenciais legadas na rota de onboarding → o gate as repassa como o login da aplicação, detecta o sucesso (BK-O43), remove todo `Set-Cookie` e encerra a sessão da aplicação (endpoint de logout da aplicação quando configurado) → código por e-mail → registro WebAuthn com verificação do usuário e credencial descobrível → aviso → ativa, ou retida (BK-O23, BK-O24). |
| BK-O22 | O endereço de e-mail vem só do diretório de contas. O usuário nunca digita nem escolhe o destino de um código. Conta sem endereço cadastrado vai para a fila de revisão. |
| BK-O23 | Se o diretório mostra que o endereço mudou depois de `epoch_start` (ou dentro da janela de retroação no `normal`), a matrícula fica retida para revisão, e o aviso também vai para o endereço anterior quando o diretório o conhece. |
| BK-O24 | Contas de alto valor (marca no diretório, lista no painel ou regra) ficam retidas para revisão na primeira matrícula em `paranoia`. O revisor verifica fora de banda por um procedimento que a implantação documenta; a decisão é auditada com a identidade do revisor. Uma assinatura por padrão, duas como opção local. |
| BK-O25 | Limites: no máximo 2 passkeys novas por conta a cada 24 h; limites de início de onboarding por endereço de origem, por ASN e por chave DBSC; orçamentos do guard (BK-F) na rota de onboarding. Passar de um limite é um sinal (S2). |
| BK-O26 | A rota de onboarding responde do mesmo jeito, com o mesmo status e um atraso mínimo fixo, exista ou não a conta, esteja a senha certa ou não, tenha o diretório um endereço ou não, tenha o código sido enviado ou não. Nunca é um oráculo de credenciais válidas. |
| BK-O27 | Acrescentar uma passkey a uma conta que já tem uma ativa exige uma asserção com uma passkey existente (BK-W20) ou, quando o usuário a perdeu, login legado + código por e-mail + aviso + quarentena (BK-W14), durante a qual a passkey nova não pode acrescentar nem remover outras. |
| BK-O28 | Guardado por credencial: id da credencial, chave pública, contador de assinaturas, flags `BE`/`BS`, AAGUID, data de criação, estado. Gravado só pelo `possessio-enroll` (S-0006). O gate lê com cache ≤ 60 s (BK-E22). |
| BK-O29 | RP ID e origens permitidas são configuração (o domínio registrável da aplicação por padrão). Atestação `none` é aceita; `BE`, `BS` e AAGUID são sinais de risco (BK-W21). Uma passkey prova o usuário, nunca o aparelho (BK-W3). |

### 6.3 Código por e-mail e relay (`BK-O3x`)

| ID | Regra |
|---|---|
| BK-O30 | Código: 8 dígitos decimais de um CSPRNG, uso único, válido por 10 minutos, no máximo 5 tentativas erradas por onboarding (depois ele termina), preso ao id do onboarding e à impressão da chave DBSC daquela sessão; guardado só como hash. |
| BK-O31 | Nenhuma mensagem tem link que autentique, confirme ou registre algo. A mensagem de código traz o código, o nome da aplicação, a hora e o local aproximado (país) e pede que a pessoa o digite só no endereço oficial, escrito como texto. O aviso traz um código de denúncia para o suporte. |
| BK-O32 | O administrador escolhe o relay no painel entre os relays configurados: SMTP submission com TLS obrigatório (porta 587 com STARTTLS, ou 465) e autenticação, ou a API HTTP de um provedor por meio de um adaptador. O TLS é verificado; não há recuo para texto aberto. As credenciais do relay ficam em KMS ou Vault (S-0011). |
| BK-O33 | O `doctor` verifica o domínio do `From`: SPF, assinatura DKIM do relay, DMARC alinhado com `p=quarantine` ou `p=reject`. Ligar a `paranoia` com uma verificação falhando exige um reconhecimento explícito registrado com seu dono. |
| BK-O34 | Se o relay falha, a entrega é repetida com backoff; depois da última tentativa a pessoa vê a mensagem uniforme e um alarme conta as falhas. Com o relay fora, nenhuma matrícula nova termina (falha fechada); passkeys existentes continuam funcionando. |
| BK-O35 | No máximo 3 códigos por destino por hora e 10 por dia, para que a funcionalidade não sirva para inundar uma caixa de e-mail. As mensagens existem nos quatro idiomas da documentação e seguem o idioma da página de onboarding. |

### 6.4 Vínculo de sessão (`BK-O4x`)

| ID | Regra |
|---|---|
| BK-O40 | Depois de uma asserção de passkey, o gate grava o cookie da sessão de passkey `__Host-pk` (id opaco, `Secure`, `HttpOnly`, `SameSite=Lax` ou mais estrito), preso à chave DBSC do navegador (obrigatório em `paranoia`). Padrões: 30 minutos ociosa, 12 horas no total. |
| BK-O41 | Em `paranoia`, a rota de login legado só é repassada dentro de uma sessão de passkey válida; fora dela o gate responde com a página de passkey (páginas) ou `401 insufficient_user_authentication` (API). Credenciais legadas nunca chegam à aplicação fora de uma sessão de passkey, exceto na rota de onboarding (BK-O21). |
| BK-O42 | Antes de repassar um login legado, o gate extrai o identificador de login do campo declarado, normaliza com as regras declaradas da aplicação (caixa, espaços, forma Unicode), calcula o pseudônimo da conta e avalia a política de correlação (BK-O51). Uma requisição com o campo repetido, em duas codificações ou ambígua é recusada (BK-G2x). Uma violação é recusada antes de repassar. |
| BK-O43 | Sucesso do login legado é a aplicação gravar seu cookie de sessão numa rota de login (BK-D11) e, quando configurado, um predicado de sucesso (status, padrão de `Location`). No sucesso, o gate vincula `hash(cookie da aplicação) ↔ sessão de passkey ↔ id da credencial ↔ pseudônimo da conta` (estende BK-D12). |
| BK-O44 | Uma vez vinculado, o cookie da aplicação só autoriza um caminho protegido junto com a sessão de passkey vinculada e um cookie curto DBSC válido. Qualquer divergência é recusada, a sessão da aplicação é encerrada (endpoint de logout quando configurado) e o sinal S3 é gerado. |
| BK-O45 | Logout na aplicação, fim da sessão de passkey, suspensão da credencial e revogação do DBSC encerram as sessões vinculadas dos dois lados. |
| BK-O46 | No `normal`, uma sessão legada que foi vinculada a uma sessão de passkey nunca mais é aceita sem ela (anti-downgrade, BK-X3). |

### 6.5 Correlação (`BK-O5x`)

| ID | Regra |
|---|---|
| BK-O50 | O registro guarda arestas `(hash da credencial, pseudônimo da conta)` com primeira vez vista, última vez vista, contagem e estado. Arestas registram o que aconteceu; nunca liberam algo que a política não permite. |
| BK-O51 | Política de cardinalidade, global e por grupo de contas, definida no painel: `one_to_many` (**padrão**: uma passkey alcança 1 conta; uma conta tem no máximo 5 passkeys), `one_to_one`, ou `many_to_many` (uma passkey alcança no máximo *k* contas, padrão 3, só dentro de um grupo compartilhado declarado). Todo afrouxamento (tetos maiores, `many_to_many`, grupos maiores) exige a segunda assinatura local (BK-R14). |
| BK-O52 | A aresta de uma passkey com a conta dela é criada na matrícula. Com `many_to_many`, o primeiro login legado em outra conta do grupo, dentro de uma sessão de passkey, cria uma aresta pendente que só fica ativa depois do código por e-mail **daquela** conta. |
| BK-O53 | No `normal` a política roda no próprio modo (padrão `enforce`; `monitor` com dono e validade, S-0003). Em `paranoia` é `enforce`. Violações são contadas por rota e por sinal. |
| BK-O54 | O aprendizado é o que as arestas mostram: quais passkeys alcançam quais contas, e com que frequência. Padrões aprendidos podem propor uma política mais apertada (só propostas, como BK-G6x); nunca afrouxam uma. |
| BK-O55 | Apagar uma credencial apaga as arestas dela; desativar uma conta no diretório suspende as arestas dela na próxima consulta. |
| BK-O56 | A política de aparelho é um parâmetro administrativo: a tela de postura da console edita `policy.reonboard` e mostra a prévia antes de assinar; a configuração local do gate a traz antes do primeiro bundle. Cada regra pode ser ligada sozinha, independente da postura. |
| BK-O57 | **Um aparelho, uma conta** (`deviceLock`): o aparelho autenticado, a passkey somada à chave DBSC do navegador ou à chave DPoP do app, só alcança o **conjunto de contas** da passkey (BK-O59), que começa com a conta em que ela foi matriculada. `off` (padrão), `under-attack` (vale só com a `paranoia` ativa) ou `always`. Enquanto vale, o DBSC é exigido e `many_to_many` age como `one_to_many`. Login numa conta fora do conjunto, sem liberação (BK-O67), é S1: a credencial é suspensa, a sessão acaba e o aparelho vai para o engano (BK-O64). Conta gravada há pouco, aparelho novo sob ataque ou ligação por aparelho pedem o código do e-mail da conta (`403 link_pending`). |
| BK-O58 | Ativação: escolher `always`, ou entrar em `paranoia` com `under-attack`, varre na hora as sessões vivas. Sessão de passkey sem chave de aparelho (DBSC desligado e navegador sem ele) acaba; todo outro aparelho fica gravado com a sua passkey. A varredura é auditada (`device_lock_on`). |
| BK-O59 | **Conjunto de contas e aparelhos** (variante A). Todo login legado bem-sucedido (a aplicação respondeu com a sessão dela) de uma passkey grava a conta no conjunto da passkey e o par aparelho-conta (auditados `account_linked`, `device_account`). `binding: passkey` (padrão): aparelho novo que prova a passkey **herda** o conjunto inteiro, e o dono recebe e-mail a cada aparelho novo de uma passkey com mais de 15 minutos; `device`: a conta só é alcançada pelos aparelhos que fizeram login nela, aparelho novo alcança a conta principal da passkey e as outras pedem o código do e-mail; `both`: as duas condições. Voltar de `device` ou `both` para `passkey` é afrouxar. Sob ataque, aparelho associado há menos de 30 dias só alcança a conta principal (BK-O68). |

### 6.6 Sinais de suspeita e novo desafio (`BK-O6x`)

| ID | Regra |
|---|---|
| BK-O60 | Sinais e ações padrão: |

| Sinal | Detectado quando | Ação |
|---|---|---|
| S1 | Uma sessão de passkey tenta login legado numa conta fora da política | Recusa antes de repassar; suspende essa credencial até ser reverificada com o código por e-mail da própria conta; aviso a essa conta |
| S2 | Uma conta recebe mais passkeys novas que o limite, ou os limites de onboarding são ultrapassados (BK-O25) | Retém as passkeys novas para revisão; novo desafio na conta |
| S3 | Um cookie da aplicação chega sem a sessão de passkey vinculada ou sem o cookie DBSC | Recusa; encerra a sessão da aplicação; novo desafio na conta |
| S4 | Mais de 3 logins legados com falha dentro de uma sessão de passkey | Encerra a sessão de passkey; novo desafio |
| S5 | Sinal de alta confiança ligado à sessão: violação de contrato do guard, anomaly score do Coraza acima do limite, desvio pela deception, bypass informado pelo sensor vindo da origem da sessão | Novo desafio na conta; o módulo do sinal age como especificado lá |
| S6 | O refresh DBSC falha ou outra chave é apresentada | Encerra a sessão de passkey e a sessão da aplicação |
| S7 | Flags `BE`/`BS` ou AAGUID mudam para a mesma credencial | Novo desafio com código por e-mail |
| S8 | Um login legado dá certo para uma conta sem sessão de passkey com a `paranoia` ativa | Alarme crítico (o gate foi contornado); proposta ao fence (S-0017) |

| ID | Regra |
|---|---|
| BK-O61 | Um novo desafio é uma asserção WebAuthn nova com verificação do usuário, presa à chave DBSC da sessão; um segundo sinal para a mesma conta em 24 horas também pede um código por e-mail. |
| BK-O62 | Sinais nunca apagam uma credencial e nunca trancam o dono da conta: S1 suspende só a credencial que se comportou mal, e as passkeys da própria conta continuam funcionando depois da reverificação. As ações por conta têm limite de frequência, para que um atacante não prenda a vítima num ciclo de desafios. |
| BK-O63 | Os sinais vão para o SIEM só com pseudônimos (BK-R16). |
| BK-O64 | O aparelho suspeito é **desviado para o engano** em vez de só recusado, também depois de um login legado bem-sucedido: S1 (login fora da política, ou um aparelho entrando numa segunda conta), S4 (mais de 3 logins falhos), S6 (o cookie da passkey sob outra chave DBSC) e S3 (cookie da aplicação sob chave alheia). Daí em diante, todo pedido desse aparelho, menos as rotas da passkey, é respondido pela zona de engano (`reonboard.DIVERT`, sem cookies, sem encaminhar); sem isca configurada, vale a recusa do sinal. O aparelho é identificado pela chave DBSC e pela sessão de passkey. |
| BK-O65 | Só são desviadas as chaves do atacante: a chave nova no S6, a chave alheia no S3, a chave que violou no S1. A chave DBSC do próprio dono nunca é desviada por um sinal levantado por outra chave. Aparelhos nativos (DPoP) nunca são desviados pelo fluxo do navegador. |
| BK-O66 | O desvio acaba em 24 horas, quando um operador libera (falso positivo, auditado `device_released`), ou quando o dono reverifica na mesma chave DBSC com a passkey e o código do e-mail da conta. Nada dele é encaminhado antes. |
| BK-O67 | **Liberação por período** (`grants`): um administrador libera mais contas para uma passkey, um aparelho ou os dois, por no máximo 90 dias e 20 contas. Enquanto vale, cada login bem-sucedido desse sujeito numa conta nova a grava no conjunto com o id da liberação; a conta fica depois que a liberação vence. Liberação com `role: operator` (exceção por função) alcança qualquer conta, nunca a grava, exige asserção de passkey com menos de 5 minutos para cada conta nova e é auditada (`role_access`). Criar ou alargar uma liberação é afrouxar (BK-O18); tirar aperta; sob ataque dispara o alarme `grant_under_attack` e continua valendo. A tela da console "Aparelhos, passkeys e contas" lista o que o gate gravou e prepara a liberação. |
| BK-O68 | **Presunção sob ataque** (`presumeDays`, 30 por padrão, de 30 a 180): enquanto a `paranoia` está ativa com um aparelho, uma conta ligado, os logins bem-sucedidos dos últimos 30 dias ficam sob suspeita. Só é presumida a conta cujo primeiro login bem-sucedido é mais antigo que isso, ou confirmada pelo código do e-mail dela; a mais nova pede o código do e-mail da conta. A console mostra isso antes de a regra poder ser ligada e pede que o administrador confirme. Encurtar a presunção é afrouxar. |

### 6.7 DBSC (`BK-O7x`)

| ID | Regra |
|---|---|
| BK-O70 | A sessão de passkey e todo caminho protegido exigem DBSC por padrão (BK-O75), e sempre em `paranoia` ou com um aparelho, uma conta (política de rota `dbsc`, ou `dpop+device` em rotas de app nativo). Não há recuo para só cookies. |
| BK-O71 | Um navegador que não completa o registro DBSC dentro da janela (BK-D40, pelo comportamento, nunca pelo `User-Agent`) recebe a página de **navegador não suportado**, servida pela Possessio e nunca pela aplicação: diz que o navegador não é suportado, pede para atualizá-lo para a versão mais recente ou trocar por outro navegador atualizado e abrir o endereço oficial de novo (como texto, sem link, BK-O31), ou usar o aplicativo oficial, no idioma da página. Chamadas de API recebem `403 {"error":"unsupported_browser"}`. A página não oferece nenhum jeito de contornar. Listar os navegadores que funcionam depende da matriz de compatibilidade fixada (§11, pergunta 2). |
| BK-O72 | A verificação DBSC acontece na primeira página do fluxo de passkey ou de onboarding, antes de qualquer credencial ser digitada, para que ninguém digite senha num navegador que será recusado. (Registro antes do login depende do rascunho DBSC fixado; **não verificado**.) |
| BK-O73 | Só quando o administrador desligou o DBSC (BK-O75), no `normal`: sem DBSC a sessão de passkey dura 15 minutos ociosa e 8 horas no total, e operações sensíveis exigem step-up (BK-W12, BK-W30). |
| BK-O74 | Apps nativos com o SDK Possessio provam o aparelho com DPoP e o registro; não precisam de DBSC, e a postura nunca recusa um aparelho registrado por falta dele. A passkey passa pelo navegador do sistema (BK-W10). |
| BK-O75 | **O DBSC é obrigatório para o navegador por padrão** (`dbsc: required`). O administrador pode pôr `dbsc: off`; isso é afrouxar e exige a segunda assinatura local (BK-R14), e religar é apertar, com uma. O `off` nunca vale em `paranoia` nem com um aparelho, uma conta. |

### 6.8 Dados pessoais (`BK-O8x`)

A correlação é dado pessoal pela LGPD: liga a credencial de uma pessoa à conta dela e ao comportamento dela. Estas regras são a parte técnica; a base legal e o relatório de impacto são do controlador (o cliente) e devem ser **confirmados com o encarregado (DPO) dele**, não são parecer jurídico.

| ID | Regra |
|---|---|
| BK-O80 | Finalidade: proteger contas e prevenir fraude na aplicação protegida. A base esperada é o legítimo interesse (LGPD art. 7º, IX) com o dever de segurança do art. 46; o modelo de implantação traz o teste de legítimo interesse e o relatório de impacto (RIPD). Nenhum dado biométrico é tratado: a verificação do usuário acontece no aparelho da pessoa e nunca chega ao Possessio. |
| BK-O81 | Minimização: pseudônimo da conta = HMAC-SHA-256 do identificador de login normalizado com uma chave por implantação no KMS; ids de credencial em hash; nenhuma senha e nenhum endereço de e-mail guardados pelo gate ou pelo registro (o endereço é lido do diretório na hora do envio); logs de entrega guardam um hash do destino e o domínio dele; endereços de origem truncados (/24, /48) em arestas e sinais. |
| BK-O82 | Retenção: arestas apagadas 90 dias depois de `last_seen`, ou junto com a credencial; sinais 90 dias; logs de entrega 30 dias. Configurável para menos, nunca para mais sem motivo registrado. |
| BK-O83 | Direitos do titular: o painel exporta e apaga tudo o que está ligado a uma conta (pela consulta ao diretório); apagar as arestas significa que a pessoa se matricula de novo. |
| BK-O84 | Os dados ficam na região da implantação; a telemetria enviada para fora é agregada e opt-in (BK-R16). |
| BK-O85 | A página de onboarding diz o que é guardado e por quê e aponta para o aviso de privacidade do controlador (URL configurada). |

### 6.9 Operação e falha (`BK-O9x`)

| ID | Regra |
|---|---|
| BK-O90 | O painel assina mudanças de postura, escolhe o relay, edita políticas de cardinalidade e regras de alto valor e trabalha a fila de revisão; não tem lógica de decisão (S-0008). O substituto aberto na CLI cobre as mesmas operações. |
| BK-O91 | Falha fechada: diretório, relay ou lado de escrita do registro fora → nenhuma matrícula termina; lado de leitura do registro inalcançável além do cache → rotas em `paranoia` recusam (BK-X5). |
| BK-O92 | Recuperação pelo suporte: depois de verificação fora de banda, um operador emite um código de recuperação de uso único (válido por 30 minutos) para uma conta; em `paranoia` exige dois operadores, manda aviso a todos os endereços cadastrados e põe a passkey nova em quarentena (BK-W14). |
| BK-O93 | Métricas por aplicação e por rota: funil de onboarding (iniciado, código enviado, código verificado, passkey criada, retida), contagem de navegador não suportado, novos desafios por sinal, revisões pendentes e há quanto tempo, taxa de entrega do relay. |
| BK-O94 | Toda mudança de postura, decisão de revisão, código de recuperação e mudança de política fica na auditoria encadeada por hash, com seus signatários. |
| BK-O95 | Com `enroll: password` o login e a senha da aplicação criam só a primeira passkey da conta: conta com passkey valendo volta ao código por e-mail (BK-O27) ou é recusada quando não há diretório e relay; erro do diretório ou do registro recusa; em `paranoia` vale sempre o código por e-mail. |

## 7. Integração com os outros componentes

| Componente | O que fornece | O que recebe |
|---|---|---|
| Gate (`BK-E`, `BK-X`) | Endpoints do RP, onboarding, vínculo de sessão, correlação, DBSC | Postura e políticas no bundle |
| Guard (`BK-G`, `BK-F`) | Contrato nas rotas de onboarding e de login (normalização do campo, recusa de ambiguidade), orçamentos para BK-O25, sinais S5 | Promoções da `paranoia` (BK-O13) |
| Coraza/CRS (BK-G15) | Anomaly score como S5 | `enforce` no nível CRS da postura |
| Sensor (`BK-N`) | Bypass (S5, S8), indicadores do host como propostas | Nada: o sensor continua só leitura |
| Fence (S-0017) | Fecha um bypass depois de S8, por decisão do operador | Uma proposta |
| Deception (S-0013) | Desvio como S5 | Sem mudança pela postura |
| `possessio-enroll` | Escritor único de credenciais e arestas, consulta ao diretório, e-mail | Pedidos de matrícula do gate |
| Keycloak (opcional) | RP na variante 1B da S-0018 | — |
| Painel / substituto na CLI | Postura, relay, políticas, revisão | Métricas, propostas |

## 8. Testes de contrato (`OT-*`)

Casos em `spec/contract/reonboard-cases.json`, gerados por `tools/contract/generate-reonboard.ts` (independente das implementações), e rodados contra toda implementação do gate (ST-113). Cada caso é um roteiro declarativo: o runner faz o papel do navegador (cookies, chave DBSC), do autenticador (a chave P-256 do caso), da aplicação legada, do diretório e do relay. 33 casos; o OT-18 depende do transporte e é teste de unidade de cada implementação (`go/reonboard/relay_test.go`).

| Teste | Caso | Esperado | Regras |
|---|---|---|---|
| OT-01 | Bundle sem postura | `normal` | BK-O10 |
| OT-02 | Cabeçalho ou campo da requisição alegando uma postura | Ignorado | BK-O10 |
| OT-03 | Bundle saindo da `paranoia` com uma assinatura | Recusado | BK-O11 |
| OT-04 | Bundle entrando na `paranoia` com uma assinatura | Aplicado | BK-O11 |
| OT-05 | `paranoia` ativa, rota configurada em `monitor` | Comporta-se como `enforce` | BK-O13 |
| OT-06 | Data de revisão da `paranoia` vencida | Continua `paranoia`, com alarme | BK-O15 |
| OT-07 | Caminho não listado em `paranoia` | Protegido | BK-O16 |
| OT-08 | Passkey registrada depois de `epoch_start` usada em `paranoia` | Pede reverificação por e-mail | BK-O14 |
| OT-09 | Sessão legada não vinculada, ao ligar | Recusada a partir daí | BK-O14 |
| OT-10 | Onboarding com senha errada, conta inexistente, sem endereço, dados válidos | Mesmo status, mesmo corpo, atraso ≥ o mínimo | BK-O26 |
| OT-11 | Onboarding com sucesso | Nenhum `Set-Cookie` da aplicação chega ao navegador; sessão da aplicação encerrada | BK-O21 |
| OT-12 | Destino do código fornecido pelo cliente | Ignorado; endereço só do diretório | BK-O22 |
| OT-13 | Endereço trocado depois de `epoch_start` | Matrícula retida; aviso ao endereço anterior | BK-O23 |
| OT-14 | Conta de alto valor, primeira matrícula em `paranoia` | Retida para revisão | BK-O24 |
| OT-15 | Terceira passkey nova para uma conta em 24 h | Retida; sinal S2 | BK-O25 |
| OT-16 | Código reutilizado, vencido, 6ª tentativa errada, preso a outra chave DBSC | Recusado; o onboarding termina na 6ª | BK-O30 |
| OT-17 | Mensagens de código e de aviso renderizadas | Nenhuma URL que carregue token ou código | BK-O31 |
| OT-18 | Relay sem TLS ou com certificado inválido | Não usado; alarme | BK-O32 |
| OT-19 | Quarto código para um endereço na mesma hora | Não enviado; resposta uniforme | BK-O35 |
| OT-20 | POST de login legado em `paranoia` sem sessão de passkey | Não repassado; página de passkey ou `401 insufficient_user_authentication` | BK-O41 |
| OT-21 | Campo de login repetido, ou em duas formas Unicode | Recusado antes de repassar | BK-O42 |
| OT-22 | Passkey da conta A loga na conta B com `one_to_many` | Recusado antes de repassar; credencial suspensa; S1; aparelho desviado | BK-O51, BK-O60, BK-O64 |
| OT-23 | O mesmo com `many_to_many` dentro do grupo | Aresta pendente até o código por e-mail de B | BK-O52 |
| OT-24 | Política afrouxada com uma assinatura | Recusada | BK-O51 |
| OT-25 | Cookie vinculado da aplicação enviado de outro navegador (outra chave DBSC, sem `__Host-pk`) | Recusado; sessão da aplicação encerrada; S3 | BK-O44 |
| OT-26 | Logout na aplicação | Sessão de passkey e sessão DBSC encerradas | BK-O45 |
| OT-27 | Sessão legada vinculada no `normal` sem sessão de passkey | Recusada | BK-O46 |
| OT-28 | Quatro logins legados com falha numa sessão de passkey | Sessão encerrada; novo desafio | BK-O60 (S4) |
| OT-29 | S1 contra uma conta | Só a credencial culpada é suspensa; a passkey do dono funciona depois da reverificação | BK-O62 |
| OT-30 | Navegador sem DBSC em `paranoia` | Página de navegador não suportado antes de qualquer formulário de credencial; API `403 unsupported_browser` | BK-O71, BK-O72 |
| OT-31 | `User-Agent` de navegador suportado sem registro DBSC | Continua não suportado | BK-O71 |
| OT-32 | Aparelho nativo registrado (DPoP) em `paranoia` sem DBSC | Permitido | BK-O74 |
| OT-33 | Arestas, sinais e logs | Nenhum identificador de login, e-mail, senha ou endereço completo em claro | BK-O81, BK-O63 |
| OT-34 | Diretório ou relay fora durante o onboarding | A matrícula não termina; passkeys existentes funcionam | BK-O34, BK-O91 |
| OT-35 | Um aparelho, uma conta em `always`: a passkey faz login numa conta fora do conjunto; outra passkey em outro navegador | Recusado antes de encaminhar; S1; aparelho desviado; a outra passkey só alcança a dela | BK-O57, BK-O64 |
| OT-36 | `under-attack` com DBSC desligado, depois entrada em `paranoia` | Varredura: a sessão sem chave de aparelho acaba; a próxima requisição pede a passkey | BK-O58 |
| OT-37 | Regra apertada com uma assinatura; afrouxada com uma, depois duas | Aplicada; recusada; aplicada | BK-O56, BK-O57, BK-O18 |
| OT-38 | Passkey da conta A faz login na conta B depois de um login bem-sucedido | Desviada para o engano; nada encaminhado; o dono reverifica e volta | BK-O64, BK-O66 |
| OT-39 | Cookie da passkey levado a outra chave DBSC (S6) | Só o aparelho novo é desviado; o dono continua | BK-O64, BK-O65 |
| OT-40 | Navegador sem DBSC no `normal`, com o DBSC ligado por padrão | Página de navegador não suportado pedindo para atualizar ou trocar de navegador, antes de qualquer formulário; API `403 unsupported_browser`; login não encaminhado | BK-O75, BK-O71 |
| OT-41 | DBSC desligado com uma assinatura, depois com duas; depois `paranoia` | Recusado; aplicado (navegador sem DBSC encaminhado); DBSC exigido de novo | BK-O75, BK-O70 |
| OT-42 | O exemplo do mantenedor: passkey num aparelho, a mesma passkey num navegador novo, liberação com duas assinaturas, dois dependentes, liberação retirada | Navegador novo herda (e-mail ao dono); liberação com uma assinatura recusada; dependentes gravados durante a liberação; depois o primeiro aparelho também os alcança; um terceiro dependente desviado | BK-O59, BK-O67 |
| OT-43 | Sob ataque: conta gravada há menos de 30 dias; aparelho novo | `403 link_pending`, depois o código do e-mail da conta abre; o aparelho novo só alcança a conta principal | BK-O68, BK-O59 |
| OT-44 | Sob ataque: conta gravada há mais de 30 dias | Presumida; encaminhado | BK-O68 |
| OT-45 | Liberação de operador: conta nova 10 minutos depois da passkey; liberação retirada | Pede a passkey de novo (303), depois encaminha; depois de retirada, desviado | BK-O67 |
| OT-46 | `binding: device`: a mesma passkey num aparelho novo; volta para `passkey` com uma assinatura | O aparelho novo só alcança a conta principal, outra pede o código do e-mail; a volta é recusada | BK-O59 |

Um enunciado Lean entra junto com a regra de modo em `formal/`: diga o bundle o que disser, a decisão em `paranoia` nunca é mais permissiva que em `normal` para a mesma requisição (monotonicidade). A escrever na próxima atualização das provas.

## 9. Ameaças

ST-118 a ST-135 em [threat-model.pt-BR.md](threat-model.pt-BR.md). As duas críticas são inerentes a qualquer re-onboarding por e-mail: o atacante que já tem a senha e a caixa de e-mail se matricula primeiro (ST-118), e um proxy de phishing em tempo real repassa senha e código para matricular a passkey do atacante (ST-120). A época, os avisos, a fila de revisão, a quarentena e a correlação reduzem as duas; não as eliminam, e por isso a matrícula antecipada no `normal` é a medida mais importante. ST-850 a ST-859 cobrem um aparelho, uma conta, o desvio e a política no bundle: um aparelho servindo muitas contas (ST-850), a recusa visível avisando o atacante de que foi visto (ST-851), o dono desviado por falso positivo (ST-852), um bundle com uma assinatura que afrouxa (ST-853), a zona de engano vazando ou encaminhando (ST-854), e o estado do desvio não compartilhado entre réplicas (ST-855), e o DBSC obrigatório por padrão deixando de fora navegadores sem suporte (ST-856), uma passkey sincronizada no aparelho do atacante herdando o conjunto (ST-857), uma liberação abusada (ST-858) e a exceção de operador usada de uma sessão roubada (ST-859).

## 10. Alternativas consideradas

| Alternativa | Quando serve | Por que não é o padrão |
|---|---|---|
| Só matrícula antecipada, sem `paranoia` | Ainda não há ataque | Faz parte deste design (§5.1); sozinha, deixa desprotegidos os que não se matricularam durante um ataque |
| Passkey só diante de sinais de risco, sem postura global | Ataque limitado a poucas contas ou rotas | Possível com as mesmas regras (novo desafio, S1..S8); perde as contas que os sinais não enxergam |
| Keycloak na frente, OIDC com passkey, identidade injetada na aplicação | O cliente já tem ou quer um IdP; a aplicação aceita um cabeçalho ou uma asserção de identidade | Projeto maior; a aplicação ainda precisa de um jeito confiável de receber a identidade (S-0002); variante 1B da S-0018 |
| Sem passkey: limites de login, checagem de senha vazada, CAPTCHA, reputação de aparelho | Alívio imediato, em horas | Não para um atacante com a senha certa; útil como complemento, e os orçamentos do guard já cobrem os limites |
| TOTP ou OTP por e-mail obrigatório em todo login | Navegadores sem DBSC precisam continuar funcionando | Pode ser repassado por phishing em tempo real; aqui é usado só para iniciar a passkey |

## 11. Perguntas em aberto

1. Se o rascunho DBSC fixado permite registro numa resposta antes da autenticação (BK-O72).
2. Quais navegadores suportam DBSC na hora de ligar; a página de navegador não suportado lê a matriz de compatibilidade, que precisa de um teste por versão de navegador.
3. Se a janela de 14 dias de `epoch_start` deveria partir do primeiro sinal de ataque visto em vez de um valor fixo.
4. Quanto do diretório de contas a aplicação legada típica consegue expor (data de troca do endereço e endereço anterior costumam faltar, o que enfraquece o BK-O23).

## 12. Implementação (Go)

Pacote `go/reonboard` (2026-11-29), só biblioteca padrão e `jsonstrict`, sem dependência nova. Os 46 casos de contrato passam, assim como os testes de unidade do verificador, do relay e da operação.

| Parte | Onde | Notas |
|---|---|---|
| Relying party WebAuthn | `go/reonboard/webauthn` | Verificador próprio do projeto, escolhido no lugar de uma biblioteca externa (2026-11-29). Atestação ignorada (formato registrado exigido, `none` com `attStmt` vazio), ES256, EdDSA e RS256 ≥ 2048, UV e UP obrigatórios, origens exatas, `crossOrigin` e `topOrigin` recusados, `rawId` igual ao do authenticatorData. Decodificador CBOR: só tamanho definido e forma mais curta, sem argumento de 8 bytes, sem chave repetida. Comparado com a go-webauthn v0.18.2 fora do repositório: 17.696 cerimônias mutadas, nenhuma aceita aqui e recusada lá (ST-260) |
| Postura | `posture.go` | Entrar: uma assinatura; sair ou baixar o nível do CRS: uma assinatura `local` mais outra distinta (o mesmo `Signer` do sync do plano de controle). Responsável e data de revisão ≤ 30 dias; nunca expira; alarme quando vence; época do ataque |
| Identificador de login | `login.go` | Formulário ou JSON; recusa campo repetido, campo também na query, marca combinante, caractere de largura zero ou de formatação e letra fora do ASCII cuja caixa vira ASCII. Pseudônimo HMAC |
| Código e limites | `codes.go` | 8 dígitos, só o HMAC guardado, preso ao onboarding e à chave DBSC, 10 min, a 6ª tentativa encerra; 3 por hora e 10 por dia por endereço |
| Fluxos | `engine.go`, `flows.go` | `/.possessio/onboard/*` e `/.possessio/passkey/*`; em `paranoia` a primeira página só inicia o registro do DBSC e não tem formulário, e o passo seguinte sem DBSC é a página de navegador não suportado (API 403). Resposta uniforme com atraso mínimo e alarme quando uma resposta passa dele (ST-262). `Set-Cookie` da aplicação retirado e sessão da aplicação encerrada na rota de onboarding. Retenção por endereço trocado, alto valor, teto e limite (S2); segunda passkey em quarentena. Reverificação digitando o login (o pseudônimo precisa bater) e código por e-mail. Aresta pendente em `many_to_many` |
| Relay | `relay.go` | SMTP 587 com STARTTLS ou 465, certificado verificado e AUTH obrigatórios, sem fallback em texto claro; retentativa com espera exponencial |
| Cadastro | `store.go` | Interface `Store` (quem escreve é o `possessio-enroll`, S-0006); `MemoryStore` para testes e nó único |

### 12.1 Ligação no gate

A ligação mantém o `ext_authz` puro (Envoy gRPC ou `http_service` com `with_request_body`). O gate fica no caminho dos dados só onde o motor precisa da resposta da aplicação: nas rotas próprias, no `POST` de login e no logout o próprio gate chama a aplicação legada por HTTP e responde no lugar do backend; nas rotas protegidas e públicas o motor só decide e o Envoy encaminha. Não precisa de `ext_proc`.

| Parte | Onde | O quê |
|---|---|---|
| Tipo de rota | `go/gate/config.go` | `"require": "reonboard"`, aceito só com o módulo registrado (`config.MODULE_MISSING`), e o gate não sobe sem `Options.Browser` |
| Ordem da decisão | `go/gate/browser.go`, `gate.go` | Sem DPoP, sem esquema `DPoP` e sem token com `cnf`, o pedido é do navegador: o `Authorization` da aplicação fica como está. Com qualquer um deles é aparelho nativo e prova DPoP, token e cadastro como em `dpop+device`; a falha é recusada e nunca cai no navegador (BK-X3). Depois vêm as extensões (guard, deceive) sobre uma passagem provisória, o desafio anti-robô e só então o motor, que tem efeitos (códigos, chamadas à aplicação). Erro do motor: `503 unavailable.REONBOARD`. A passagem mantém o `possessio-context` do gate; o fluxo não escreve cabeçalho de identidade. As respostas têm o tipo de decisão `respond` (log de decisão e telemetria do sync) |
| Host | `go/reonboard/gatehost` | `gate.BrowserFlow`: monta o `reonboard.Request` (caminho normalizado, query, cabeçalhos, corpo só quando visto, origem, modo da rota, `Device` vindo do núcleo, `HostForwards`); transforma `Deferred` numa passagem com o cabeçalho `Cookie` sem os cookies do Possessio, e qualquer outra resposta em `respond` com cada `Set-Cookie` à parte. Corpo declarado e não visto numa rota que o motor atende é `503 unavailable.REONBOARD_BODY` |
| DBSC do navegador | `gatehost`, `go/dbsc` | `RegisterDBSC` cria o cookie âncora `__Host-possessio-dbsc` e manda `Secure-Session-Registration` para `/.possessio/dbsc/register`; refresh em `/.possessio/dbsc/refresh`; cookie curto `__Host-possessio-dbsc-bound`. Cookie curto válido dá ao motor o thumbprint da chave; sessão viva com cookie curto vencido recebe `401` com `Secure-Session-Challenge`, nunca passagem só com a âncora (BK-D3). `EndDBSC` revoga a sessão e apaga os dois cookies (BK-O45). Os dois nomes começam com `__Host-possessio-`, que o motor tira antes da aplicação |
| Aplicação legada | `gatehost.HTTPUpstream` | Só `http(s)://host[:porta]`; sem seguir redirecionamento, com prazo e resposta limitada a 1 MiB; cabeçalhos `possessio-*`, `x-possessio-*`, XFCC e de salto do cliente nunca seguem; a asserção do gate para este pedido vai junto |
| Motor | `go/reonboard` | `Request.HostForwards` e `Response.Deferred`; `Answers(método, caminho)`; `StripOwnCookies` exportado; `ReportSession(sinal, cabeçalho, origem)` sinaliza a conta da sessão do `__Host-pk` |
| Adaptadores | `go/adapter` | `Decision.ResponseCookies` e `Verdict.ResponseCookies`; o Envoy gRPC acrescenta cada `Set-Cookie` (`APPEND_IF_EXISTS_OR_ADD`) nas respostas e nas passagens e mantém o content-type do gate; o `http_service` faz o mesmo e agora passa o corpo do pedido (corpo parcial não conta como visto); o `/v1/check` acrescenta `response.cookies` só quando há; o `auth_request` do nginx não leva nem o corpo nem vários cookies e responde `503 unavailable.REONBOARD_ADAPTER` |
| Postura e política de aparelho | `gatehost.Apply`, `cpsync` `RunnerOptions.Reonboard` | O bundle traz `policy.posture` e `policy.reonboard` (BK-O18). O sync chama `Reonboard` com o bundle verificado e seus assinantes; o `Apply` aplica a postura, depois a política, pulando o que não mudou, e o motor confere o afrouxamento de novo. Falha vira o alarme `cpsync.reonboard_failed`. `gatehost.PostureChange` e `gatehost.PolicyChange` leem a configuração local antes do primeiro bundle, assinada como `local`. A camada de runtime do `possessio-l7`, que o desafio usa, não é lida aqui: ela não traz dono, data de revisão nem assinatura |
| Um aparelho, uma conta e desvio | `go/reonboard/device.go`, `flows.go` | Chave DBSC presa à conta por 24 h; varredura na ativação; `Response.Divert` com `DivertID` e `DivertSignal`; `ReleaseDiversion(id, operador)`; liberação na reverificação; `ReportSessionDevice(sig, cabeçalho, dbsc, origem)` desvia o aparelho que reporta. Estado em memória, como as sessões de passkey (item 1 abaixo, ST-855) |
| Engano | `gatehost.WithDecoy` | O pedido desviado é respondido pelo `deceive/zone` (`reonboard.DIVERT`, cookies descartados, `no-store`); o plano de latência da isca não é aplicado no gate |
| Console | tela de postura em `go/console` | Mostra a postura e edita DBSC, um aparelho uma conta, ligação, presunção, cardinalidade, tetos e modo; ligar a regra pede a confirmação da presunção de 30 dias; a prévia nomeia cada afrouxamento antes de assinar |
| Conjunto de contas e liberações | `go/reonboard/device.go` (`reach`, `recordAccess`), `store.go` (`DeviceLink`), `go/console/devices.go` | Conjunto por passkey e por aparelho, herança, liberações, step-up do operador, presunção; a tela "Aparelhos, passkeys e contas" lê a trilha do gate (`reonboard.*`) em pseudônimo e prepara liberações para a política assinada; a chave DPoP do app nativo é o aparelho (`DeviceKey`). Estado em memória (ST-855) |

Mapeamento do desafio anti-robô (S-0032, S-0033) para os sinais do §6:

| Resultado do desafio num pedido com sessão `__Host-pk` | Sinal |
|---|---|
| `challenge.INVALID` (prova forjada) ou `challenge.REPLAY` (prova usada de novo) | S5 para a conta da sessão: novo desafio, com o teto do BK-O62 |
| `challenge.REQUIRED`, `EXPIRED`, `WEAK`, `MULTIPLE`, `PROVIDER_UNAVAILABLE` | Nenhum: normal sob ataque ou num cliente lento |
| Pontuação de risco acima do limiar (S-0033) | Nenhum: a nota nunca recusa sozinha, e encerrar a sessão é uma recusa |

Testes: `go/gate/browser_test.go` (tipo de rota, ordem, aparelho nativo, sem queda para o navegador, extensão e desafio antes do fluxo, cabeçalhos de identidade), `go/reonboard/host_test.go` e `go/reonboard/gatehost/gatehost_test.go`, que passa os pedidos por `envoy.Request`, `core.Adapter`, `gate.Check`, o host e o motor de verdade, com a aplicação legada num servidor HTTP de teste: página do onboarding com a oferta do DBSC, registro e refresh do DBSC alimentando o motor, `paranoia` sem DBSC (API `403 unsupported_browser`, página `303` para a passkey), passagem sem os cookies do Possessio, login legado respondido pelo gate com os dois cookies da aplicação, login sem o corpo recusado, logout encerrando o DBSC, aparelho nativo em `paranoia`, postura local, o mapeamento para S5. Os testes dos adaptadores cobrem os cookies e o content-type no Envoy gRPC, no `http_service`, no `/v1/check` e no nginx.

Páginas e pontos de login (`go/reonboard/ui.go`, `ui/ui.css`, `ui/ui.js`, `authpoints.go`, `enroll.go`): o gate serve páginas próprias para criar e usar a passkey na frente da aplicação legada, com a marca do Possessio, o nome da aplicação, a cor de destaque do administrador ou o logo da aplicação (PNG, JPEG ou WebP), nos quatro idiomas, e nada inline (folha de estilo, tema e script em `/.possessio/ui/`). O script conduz a cerimônia WebAuthn contra os endpoints JSON que já existem. `Enroll: "password"` deixa o login e a senha que a aplicação aceita bastarem para criar a passkey, sem o código por e-mail (volta ao código em `paranoia`). `LoginPoints` declara outros pontos de login, cruzados com a passkey como o principal; POST, PUT ou PATCH com campo de senha num caminho não declarado é achado e registrado (`AuthPoints`, auditoria `auth_point_found`) e, em `paranoia`, com o aparelho preso ou com `UnknownLogin: "enforce"`, é cruzado com a passkey quando dá para ler a conta e recusado (`403 login_unverifiable`) quando não dá, a não ser que a sessão da aplicação já esteja presa a esta sessão de passkey. O `cmd/possessio-gate` monta o motor e o host por `POSSESSIO_REONBOARD_CONFIG` (adaptador de diretório HTTP, relay SMTP, cadastro em arquivo para uma réplica). Testes: `ui_test.go`, `authpoints_test.go`, `enroll_test.go`, `adapters_test.go`, `gatehost/pages_test.go`, `cmd/possessio-gate/reonboard_test.go`.

Ainda não feito, nesta ordem:

1. Armazenamento compartilhado de sessões de passkey, vínculos de cookie, estado do onboarding e sessões DBSC do navegador (Redis, como o cache de replay), e o lado de leitura em PostgreSQL de credenciais e arestas. Até lá, uma réplica do gate ou sessões presas por `__Host-pk` (ST-261).
2. O `possessio init` gravando a postura e a política de aparelho no wizard, e os comandos `possessio reonboard posture|relay|policy|review` na CLI. Os membros do bundle existem (BK-O18).
3. Chaves do motor vindas do KMS (hoje em arquivo, como o segredo do desafio).
4. `doctor`: SPF, DKIM e DMARC do domínio do `From` (BK-O33) e prontidão (BK-O17).
5. Adaptadores de diretório por visão de banco e LDAP, e de relay por API HTTP (o de diretório por HTTP existe).
6. Tela da console com os pontos de login achados (`Engine.AuthPoints`) para o administrador declarar, e teste das páginas em navegadores de verdade (Chrome, Safari, Firefox; passkey e DBSC) no laboratório.
7. O enunciado Lean de monotonicidade (`paranoia` nunca mais permissiva que `normal`), com a próxima atualização das provas. Os enunciados da política de aparelho estão em `formal/PossessioFormal/Suite/Reonboard.lean`.
