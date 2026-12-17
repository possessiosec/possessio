# Arquitetura

[English](architecture.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-27 · documento de design; quais componentes têm código está em [docs/pt-BR/roadmap.md](../../docs/pt-BR/roadmap.md). Os diagramas seguem o [modelo C4](https://c4model.com/) e são escritos em flowcharts Mermaid para renderizar em qualquer host Git.

A suíte separa **decidir** de **aplicar a decisão (enforce)**. Um serviço de decisão, `possessio-gate`, construído sobre `possessio-server`, decide se uma requisição traz prova de posse válida. Proxies e gateways que já existem aplicam essa decisão. O backend legado recebe a requisição mais uma asserção de contexto assinada e não muda em mais nada.

**O login padrão não precisa de servidor de identidade extra.** A passkey é verificada pelo próprio gate, o aparelho é cadastrado pelo `possessio-enroll` e o token de acesso vem do provedor de identidade do próprio cliente; o gate prende o aparelho em toda chamada ([ADR S-0018](adr/S-0018-reonboard.pt-BR.md) variante 1A, BK-S5). O Keycloak com o `possessio-keycloak` é uma integração **opcional**, para o cliente que quer um IdP da suíte ou precisa intermediar um que não prende o token ao aparelho (variante 1B). A CA de aparelhos é step-ca por padrão; EJBCA é a opção corporativa quando a borda precisa de OCSP. Os componentes de servidor são em Go ([ADR S-0015](adr/S-0015-implementation-languages.pt-BR.md)); JVM fica só na extensão do Keycloak e no `possessio-context` para backends JVM.

## 1. Contexto do sistema (C4 nível 1)

```mermaid
flowchart TB
    user([Usuário final])
    app["App mobile<br/>com Possessio SDK"]
    browser["Navegador<br/>(DBSC quando suportado)"]
    suite["<b>Suíte de adoçãa Possessio</b><br/>gate, adapters, extensões de IdP,<br/>enrollment, PKI, CLI"]
    legacy[("API ou app web legado<br/>sem DPoP, mTLS, passkey ou DBSC")]
    idp["Provedor de identidade do cliente<br/>(Keycloak opcional)"]
    credsync["Provedor de passkey<br/>(iCloud Keychain, Google Password Manager)"]
    attest["Atestação da plataforma<br/>(App Attest, Play Integrity, Key Attestation)"]
    ops([Operador])
    siem["SIEM e monitoramento"]

    user --> app
    user --> browser
    app -- "DPoP + mTLS" --> suite
    browser -- "DBSC, cookies" --> suite
    suite -- "requisição + asserção de contexto" --> legacy
    app -- "Authorization Code + PKCE + dpop_jkt" --> idp
    idp <--> suite
    app -. "cerimônia de passkey" .-> credsync
    suite -- "verificar atestação" --> attest
    ops -- "init, doctor, flags de modo" --> suite
    suite -- "decisões, alarmes" --> siem
```

A suíte fica entre todo cliente e o sistema legado. Ela nunca armazena senhas de usuários e nunca vê chaves privadas de passkey.

## 2. Contêineres (C4 nível 2)

```mermaid
flowchart LR
    subgraph clients["Clientes"]
        sdk["Possessio SDK<br/>Swift, Kotlin, Android"]
        br["Navegador"]
    end

    subgraph edge["Borda (existente ou empacotada)"]
        tls["Terminador TLS<br/>Envoy, nginx, Kong, borda comercial"]
        pep["Adapter de enforcement<br/>ext_authz, auth_request, plugin"]
    end

    subgraph dp["Data plane Possessio"]
        gate["possessio-gate<br/>Go; relying party de passkey por padrão"]
        cache[("Cache de replay e challenges<br/>Redis")]
        reg[("Registro de dispositivos e sessões<br/>PostgreSQL")]
    end

    subgraph id["Identidade (opcional)"]
        kc["Keycloak<br/>+ possessio-keycloak"]
    end

    subgraph pki["PKI de dispositivos"]
        enroll["possessio-enroll"]
        ca["step-ca (padrão) ou EJBCA<br/>2 intermediárias"]
        kms[("HSM ou KMS")]
        crl["Publicador de CRL e OCSP"]
    end

    subgraph cp["Control plane"]
        cfg["Config e flags de modo<br/>(Git ou serviço de flags)"]
        cli["possessio CLI<br/>init, doctor"]
        inv["Inventário e alarmes de expiração"]
        console["Console (comercial, opcional)"]
    end

    legacy[("Backend legado")]

    sdk -- "TLS + certificado de cliente" --> tls
    br -- "TLS" --> tls
    tls --> pep
    pep -- "check(request)" --> gate
    gate --> cache
    gate -- "leitura, cache ≤ 60 s" --> reg
    pep -- "requisição + asserção de contexto" --> legacy
    kc -- "verificação de binding, eventos" --> gate
    sdk -- "enroll: atestação + CSR" --> enroll
    enroll -- "único escritor" --> reg
    enroll --> ca
    ca --> kms
    ca --> crl
    crl -- "CRL" --> tls
    cfg --> gate
    cfg --> pep
    cli -. "probes" .-> tls
    inv --> ca
    console -.-> cfg
```

| Contêiner | Tecnologia | Responsabilidade | Possui |
|---|---|---|---|
| Possessio SDK | Swift, Kotlin | Chaves em hardware, proofs DPoP, identidade mTLS, enrollment, orquestração de passkey | Nada no servidor |
| Terminador TLS | Envoy, nginx, Kong ou a borda da organização | Handshake TLS e de certificado de cliente, verificação de CRL, sanitização de headers | Certificado da borda |
| Adapter de enforcement | Filtro Envoy `ext_authz`, nginx `auth_request`, plugin Kong, callout JVM | Chama o gate, aplica o veredito, remove e injeta headers | Nada; sem estado |
| `possessio-gate` | Go | DPoP, binding, DBSC, modo, assinatura da asserção de contexto; relying party de passkey (WebAuthn) por padrão | Chave de assinatura da asserção, chaves HMAC de nonce |
| Cache de replay e challenges | Redis com set-if-absent atômico | `jti`, challenges de passkey, challenges de DBSC | Estado efêmero |
| Registro de dispositivos e sessões | PostgreSQL | Dispositivos (`device_id`, `sub`, `jkt`, serial do certificado, estado), sessões DBSC, log de auditoria | Estado de posse |
| Keycloak + `possessio-keycloak` (opcional) | Keycloak SPI (JVM) | Passkey vinculada a `dpop_jkt`, client policy de device-binding, consulta de certificado a partir de asserção assinada, eventos de revogação | Contas de usuário, credenciais de passkey |
| `possessio-enroll` | Go | Atestação, verificação de CSR, emissão, renovação, revogação; único escritor do registro | Trilha de auditoria de enrollment |
| step-ca (padrão) ou EJBCA (opção, OCSP) | CA empacotada | Assina certificados de dispositivo com duas intermediárias sobrepostas | Chaves da CA (em HSM/KMS) |
| Publicador de CRL e OCSP | Recurso da CA ou assinador `possessio-crl` | CRL sem Issuing Distribution Point; OCSP onde a borda o usa | Dados de revogação publicados |
| Control plane | Config gerenciada em Git, serviço de flags, CLI | Modos, expiração de `monitor`, inventário, diagnósticos | Estado desejado |

## 3. Componentes de `possessio-gate` (C4 nível 3)

```mermaid
flowchart TB
    in["API do adapter<br/>gRPC ext_authz v3, HTTP check, in-process"]
    norm["Normalizador de requisição<br/>URL pública (BK-S3), headers, identidade do peer"]
    peer["Autenticador de peer<br/>qual hop está chamando (BK-X20)"]
    route["Política de rota<br/>modo, proofs exigidas, expiração (BK-X1..X6)"]
    dpop["Verificador DPoP<br/>possessio-server (BK-S1..S8)"]
    tok["Verificador de access token<br/>JWKS (BK-S7)"]
    cert["Binding do certificado de cliente<br/>a partir da asserção da borda (BK-E12)"]
    bind["Binding de dispositivo<br/>consulta ao registro (BK-S5)"]
    dbsc["Sessão DBSC<br/>possessio-dbsc (BK-D*)"]
    psk["Verificação de step-up<br/>possessio-passkey (BK-W*)"]
    dec["Decisão<br/>allow, deny, challenge, monitor-allow"]
    asrt["Assinador da asserção de contexto<br/>(BK-X10..X15)"]
    tel["Telemetria e auditoria<br/>motivos, nunca segredos"]

    in --> peer --> norm --> route
    route --> dpop --> tok --> cert --> bind
    route --> dbsc
    bind --> psk
    dbsc --> dec
    psk --> dec
    bind --> dec
    dec --> asrt
    dec --> tel
```

A ordem importa e segue a biblioteca: assinatura antes do cache, binding antes de registrar o `jti`, modo só depois de todas as verificações rodarem, de modo que `monitor` registra o motivo exato que `enforce` teria dado.

## 4. Componentes de `possessio-keycloak` (C4 nível 3, opcional)

Só quando a instalação escolhe o Keycloak (`install.sh apply --idp keycloak`, que soma o `compose.keycloak.yaml`). A instalação padrão não tem Keycloak.

```mermaid
flowchart LR
    subgraph kc["Processo Keycloak"]
        auth["Authenticator de passkey<br/>challenge vinculado a dpop_jkt"]
        policy["Executor de client policy<br/>device-binding em /token"]
        x509["Provedor de consulta X.509<br/>lê a asserção assinada da borda"]
        evt["Event listener<br/>logout, desativação, credencial removida"]
        res["Recurso do realm<br/>receptor de webhook do registro"]
    end
    gate["possessio-gate"]
    reg[("Registro")]
    edge["Borda"]

    edge -- "asserção de certificado assinada" --> x509
    policy -- "o jkt está registrado para o sub?" --> gate
    evt -- "revogar sessões, dispositivos" --> reg
    reg -- "dispositivo revogado" --> res
```

As extensões ficam pequenas porque rodam dentro do processo do IdP: um bug ali é um bug no IdP. O enrollment não fica dentro do Keycloak por padrão ([ADR S-0004](adr/S-0004-idp-extensions-minimal.pt-BR.md)).

## 5. Perfis de implantação

O mesmo gate é implantado de uma de quatro formas. Cada perfil passa nos mesmos testes de contrato.

| Perfil | Formato | Quando | Latência adicionada (alvo) |
|---|---|---|---|
| **A. Decisão sidecar** | Envoy ou nginx na frente do serviço legado; `ext_authz` ou `auth_request` para um gate em loopback ou socket Unix | Padrão para Kubernetes e VMs | ≤ 2 ms p99 em loopback (**alvo, não medido**) |
| **B. Decisão central** | API gateway existente chama um cluster de gates via mTLS | Organizações com um gateway central que não podem substituir | ≤ 5 ms p99 na mesma zona (**alvo**) |
| **C. Embarcado** | Gateway na JVM hospeda `possessio-server` in-process (callout JVM, interceptor customizado) | Gateways com pontos de extensão JVM | Nenhuma além da validação |
| **D. Reverse proxy** | O próprio `possessio-gate` faz proxy para o backend | Apenas laboratórios e implantações pequenas | Um hop |

O perfil C não mantém estado local: o cache de replay e o registro continuam compartilhados, senão dois nós do gateway aceitariam o mesmo `jti` uma vez cada.

```mermaid
flowchart LR
    subgraph A["Perfil A · sidecar"]
        a1["Envoy"] -- "ext_authz (UDS)" --> a2["gate"]
        a1 --> a3[("legacy")]
    end
    subgraph B["Perfil B · central"]
        b1["API gateway"] -- "mTLS" --> b2["cluster de gates"]
        b1 --> b3[("legacy")]
    end
    subgraph C["Perfil C · embarcado"]
        c1["Gateway + possessio-server"] --> c3[("legacy")]
    end
```

## 6. Fronteiras de confiança

```mermaid
flowchart LR
    subgraph TB0["TB0 · hardware"]
        hw[("Secure Enclave, StrongBox, TPM")]
    end
    subgraph dev["Dispositivo"]
        app["App ou navegador"]
    end
    subgraph TB1z["Internet"]
    end
    subgraph edgez["Zona de borda"]
        tls["Terminador TLS"]
        pep["Adapter"]
    end
    subgraph dpz["Zona do data plane"]
        gate["gate"]
        state[("cache, registro")]
    end
    subgraph appz["Zona legada"]
        legacy[("backend")]
    end
    subgraph idz["Zona de identidade (opcional)"]
        kc["Keycloak"]
    end
    subgraph pkiz["Zona de PKI"]
        enroll["enroll"]
        ca["CA + KMS"]
    end
    subgraph cpz["Control plane"]
        cfg["config, flags, CLI"]
    end

    hw --- app
    app -- "TB1" --> tls
    tls -- "TB2" --> pep
    pep -- "TB3" --> gate
    gate -- "TB4" --> state
    pep -- "TB5" --> legacy
    app -- "TB6" --> kc
    tls -- "TB6" --> kc
    app -- "TB7" --> enroll
    enroll -- "TB7" --> ca
    cfg -- "TB8" --> gate
```

| Fronteira | Atravessa | O que deve valer | Regras |
|---|---|---|---|
| TB0 | Chave privada ↔ app | Chaves são criadas em hardware, não exportáveis, nunca atravessam | BK-K*, BK-A10 |
| TB1 | Cliente ↔ borda (internet) | Tudo é visível ao atacante; TLS, certificado de cliente opcional | BK-C*, BK-E10 |
| TB2 | Terminador TLS ↔ adapter | A identidade do certificado viaja em um header escrito apenas pelo terminador; cópias do cliente são removidas | BK-E11, BK-E12 |
| TB3 | Adapter ↔ gate | O gate sabe qual adapter está chamando; o veredito não pode ser forjado na volta | BK-X20, BK-E20 |
| TB4 | Gate ↔ estado compartilhado | Falhas de cache e registro fecham o acesso (fail closed); apenas o serviço de enrollment escreve dispositivos | BK-X5, BK-A30 |
| TB5 | Adapter ↔ backend legado | O backend só aceita tráfego do adapter, e a identidade chega como asserção verificável | BK-X10..X15 |
| TB6 | App e borda ↔ IdP | O IdP lê o certificado apenas de uma asserção assinada da borda; o login vincula `dpop_jkt` | BK-I10..I22 |
| TB7 | App ↔ enrollment ↔ CA | Atestação antes da emissão; chaves da CA em HSM/KMS; registro escrito por um único serviço | BK-A* |
| TB8 | Control plane ↔ data plane | Mudanças de modo são autenticadas, auditadas e expiram; nenhum cliente escolhe um modo | BK-X4, BK-X6, BK-L* |
| TB9 | Código de terceiros | Plugins dentro de gateways e IdPs comerciais, sincronização do provedor de passkey, implementações de DBSC nos navegadores | ST-20..ST-24 |
| TB10 | Host legado (sensor, fence) ↔ coletor | O host não é confiável: o sensor só lê e envia para fora envelopes assinados e encadeados por hash; nada do que ele reporta afrouxa uma decisão. O fence opcional só busca comandos assinados de escopo fixo | BK-N*, ST-77..ST-97, ST-110, ST-111 |
| TB11 | Suíte ↔ SIEM | Os eventos saem redigidos e pseudonimizados, por TLS com servidor verificado; o SIEM nunca é consultado e nunca decide; uma trilha encadeada por hash com checkpoints assinados fica no local | BK-T20..T22, BK-T40..T43, BK-T52 |

## 7. Atributos de qualidade

| Atributo | Alvo | Como |
|---|---|---|
| Corretude | Toda implementação concorda em todos os motivos | Suíte de contrato (BK-S8) estendida com casos da suíte (BK-X30) |
| Disponibilidade | Falha do gate nunca abre a porta; o modo degradado é explícito | Fail closed (BK-X5); `monitor` é uma decisão, não um fallback |
| Latência | Ver perfis de implantação | Cache local do registro (≤ 60 s), cache de JWKS, nenhuma chamada de rede no caminho crítico, exceto o cache de replay |
| Tempo de revogação | ≤ TTL do cache do registro + atualização da CRL do certificado | BK-A40 |
| Privacidade | Nenhum dado pessoal em certificados, asserções ou logs | BK-X15, BK-A12 |
| Operabilidade | Um comando para subir, um para diagnosticar | BK-L* |

## 8. Layouts com load balancer na frente

A maioria dos sistemas já tem um load balancer. Onde ele termina o TLS define quem vê o certificado de cliente e, portanto, onde a identidade do certificado passa a viajar em um header. Três layouts são suportados; qualquer outro é uma variante de um deles.

### Layout L1 · load balancer L4, passthrough

```mermaid
flowchart LR
    c["Cliente"] -- "TLS + certificado de cliente<br/>(ponta a ponta)" --> lb["Load balancer L4<br/>passthrough TCP,<br/>PROXY protocol v2"]
    lb --> p1["Proxy Possessio #1<br/>termina mTLS"]
    lb --> p2["Proxy Possessio #2<br/>termina mTLS"]
    p1 --> g["gate"]
    p2 --> g
    g --> r[("Redis: jti, nonce,<br/>challenges")]
    p1 -- "requisição + asserção de contexto" --> be[("legacy")]
    p2 --> be
```

O load balancer nunca enxerga dentro do TLS, então não existe header de certificado antes do proxy Possessio. Este é o layout mais forte e a recomendação padrão. O IP do cliente chega ao proxy apenas pelo PROXY protocol v2 (BK-E40); sem ele, rate limits por IP ficam cegos.

### Layout L2 · load balancer L7 termina o mTLS

```mermaid
flowchart LR
    c["Cliente"] -- "TLS + certificado de cliente" --> lb["Load balancer L7<br/>termina mTLS,<br/>escreve XFCC"]
    lb -- "mTLS LB → proxy<br/>+ XFCC" --> p["Proxy Possessio<br/>confia em XFCC apenas<br/>do certificado do LB"]
    x["Qualquer outro"] -. "XFCC forjado" .-> p
    p --> g["gate"]
    p -- "asserção de contexto" --> be[("legacy")]
```

O load balancer passa a ser a única parte que viu o certificado. O proxy remove qualquer header de certificado que não chegue por uma conexão autenticada como o load balancer (BK-E11, BK-E41) e recusa XFCC com mais de um elemento (BK-E13). O `htu` é verificado contra a URL **pública**, reconstruída a partir da configuração ou do host e porta encaminhados pelo load balancer, nunca do endereço interno (BK-S3, BK-E42).

### Layout L3 · borda em múltiplas camadas (CDN ou WAF → gateway de aplicação → API gateway)

```mermaid
flowchart LR
    c["Cliente"] -- "TLS + certificado de cliente" --> e1["Borda / CDN / WAF<br/>termina mTLS, escreve XFCC"]
    e1 -- "mTLS" --> e2["Gateway de aplicação<br/>WAF, repassa XFCC, DPoP,<br/>Authorization intactos"]
    e2 -- "mTLS" --> e3["API gateway<br/>+ adapter Possessio (plugin)"]
    e3 --> g["gate (perfil B ou C)"]
    e3 -- "asserção de contexto" --> be[("legacy")]
```

Cada hop aceita apenas o hop anterior, por mTLS (preferido) ou rede privada, e todo hop remove headers de identidade que ele mesmo não escreveu (BK-E43). A identidade do certificado é convertida uma vez, no primeiro hop, em um header; a partir do API gateway ela se torna a asserção de contexto assinada. A CRL deve ser uma que o primeiro hop aceite: algumas pilhas TLS (BoringSSL) rejeitam todo certificado quando a CRL carrega um Issuing Distribution Point (BK-A23).

### Layout L4 · CDN ou WAF de terceiros na frente (Cloudflare, CloudFront, outros)

Uma CDN ou WAF em nuvem termina o TLS do cliente na própria rede. O certificado do dispositivo, portanto, termina ali: a origem nunca o vê, a menos que a CDN o verifique e encaminhe o resultado. Três opções, em ordem de preferência:

```mermaid
flowchart LR
    subgraph o1["L4a · host só-mTLS contorna a CDN"]
        c1["App"] -- "host mTLS (somente DNS, sem proxy)" --> p1["Proxy Possessio<br/>(Envoy, termina mTLS)"]
        w1["Navegador"] -- "host web" --> cdn1["CDN / WAF"] --> p1
    end
    subgraph o2["L4b · a CDN verifica o certificado de cliente"]
        c2["App"] -- "mTLS" --> cdn2["CDN com verificação<br/>de certificado de cliente"]
        cdn2 -- "origin pull mTLS<br/>+ header de certificado verificado" --> p2["Proxy Possessio<br/>confia no header apenas sobre<br/>o mTLS de origin pull da CDN"]
    end
    subgraph o3["L4c · passthrough TCP na CDN"]
        c3["App"] -- "TLS + certificado de cliente,<br/>ponta a ponta" --> cdn3["CDN L4 / proxy TCP"] --> p3["Proxy Possessio<br/>termina mTLS"]
    end
```

- **L4a** (recomendado): o host que exige mTLS de dispositivo não passa pelo proxy da CDN; os hosts web e públicos continuam atrás dela. A inspeção de WAF desse host de API acontece então no proxy Possessio ou no WAF próprio da organização.
- **L4b**: somente se a CDN validar certificados de cliente contra a CA de dispositivos enviada a ela e se autenticar na origem com mTLS de origin pull. O header de certificado é confiável apenas nessa conexão mTLS, nunca porque a requisição "veio das faixas de IP da CDN", que são compartilhadas por todos os clientes da CDN (BK-E48). O suporte e o formato do header por fornecedor **não verificado** e ficam fixados na matriz de compatibilidade.
- **L4c**: a CDN encaminha TCP sem terminar o TLS (modo L4), que é o layout L1 com a CDN como balanceador. O WAF da CDN não inspeciona esse tráfego.

O DPoP funciona sem mudanças em todas as opções, porque a proof vai em um header HTTP e a CDN o repassa; apenas o `htu` deve usar a URL pública (BK-E14).

### Regras que valem em todos os layouts

| Preocupação | Regra | ID |
|---|---|---|
| Replay entre instâncias | `jti`, janelas de nonce e challenges vivem em um único cache compartilhado com set-if-absent atômico; nunca por instância. O `jti` usado fica guardado pelo maior prazo que a configuração aceita (`maxAgeSeconds` até 300, `skewSeconds` até 60), não pelo prazo atual: uma recarga ou outra instância com prazo maior não o aceita de novo | BK-E44 |
| Sticky sessions | Não são necessárias nem usadas; qualquer instância pode atender qualquer requisição | BK-E45 |
| Health checks | Vão para uma porta ou caminho separado, fora do mTLS e fora do gate; nunca carregam identidade e nunca chegam ao backend legado pelo gate | BK-E46 |
| Relógios | Todos os proxies, gates e o IdP sincronizados por NTP; alarme acima de 2 s de deriva, porque as janelas de `iat` são de segundos | BK-E47 |
| URL pública | Uma origem pública configurada por rota; host e porta encaminhados aceitos apenas do hop autenticado | BK-E42 |
| IP do cliente | PROXY protocol v2 (L1) ou a entrada mais à direita do `X-Forwarded-For` do hop confiável (L2, L3) | BK-E40 |

As ameaças específicas desses layouts são ST-30 a ST-35 em [threat-model.md](threat-model.pt-BR.md).

## 9. Cenários de adoção

### 9.1 Uma API existente com bearer tokens simples

O padrão "porteiro". A API mantém seu código; um proxy é colocado na frente dela.

1. **Insira o proxy em modo `off`.** O tráfego flui como antes; o gate apenas lê e registra o que os clientes enviam (versão, se existe uma proof).
2. **Distribua o SDK no app** atrás de uma flag remota. As novas versões do app enviam proofs DPoP e, após o enrollment, um certificado de cliente. As versões antigas continuam funcionando.
3. **Mude as rotas para `monitor`.** O gate valida tudo e registra o motivo pelo qual recusaria, sem recusar (BK-X2). Tokens vinculados já são aplicados (enforce) aqui: um token com `cnf` nunca é aceito sem sua proof (BK-X3). O mesmo vale para quem já cadastrou aparelho: depois do cadastro, revogado ou não, o modo relaxado deixa de valer para esse usuário em toda rota, e o pedido dele que não cumpre a exigência da rota é recusado. As rotas que não exigem aparelho consultam o cadastro só enquanto estão relaxadas, e sem resposta o pedido não passa; em `enforce` elas decidem sem o cadastro.
4. **Feche o backend.** O backend aceita tráfego apenas do proxy (mTLS ou rede privada) e lê a identidade da asserção de contexto, `Possessio-Context` (BK-X10). O backend a verifica com a biblioteca verificadora (S-0002). Somente se `doctor --probe` mostrar que ele não consegue, com mTLS no hop e uma exceção explícita e com expiração confirmada no wizard, o adapter também escreve `X-Possessio-User` e `X-Possessio-Device` (BK-X14).
5. **Mude as rotas para `enforce`** uma a uma, quando a parcela medida de proofs válidas cruzar o gate do plano de rollout. O botão de desligar é mover a rota de volta para `monitor`, que expira sozinho (BK-X4).

```mermaid
flowchart LR
    subgraph before["Antes"]
        a0["App"] -- "Bearer" --> b0[("API")]
    end
    subgraph after["Depois"]
        a1["App + SDK"] -- "DPoP + mTLS" --> px["Proxy Possessio<br/>off → monitor → enforce"]
        px -- "Possessio-Context (JWS,<br/>verificado pelo backend)" --> b1[("Mesma API, alcançável<br/>apenas pelo proxy")]
    end
```

### 9.2 Uma aplicação web pronta com sessões por cookie

A aplicação web também não é alterada. O proxy termina o DBSC na frente dela ([web-and-passkey.md §3](web-and-passkey.pt-BR.md)).

1. O proxy é configurado com a rota de login do app e o nome do cookie de sessão.
2. Quando a resposta de login do app define o cookie de sessão, o proxy adiciona o header de registro DBSC. O navegador cria uma chave (no TPM quando presente) e a registra no proxy.
3. O proxy vincula o hash do cookie de sessão do app à sessão DBSC e, a partir daí, exige o cookie DBSC curto, renovado com uma proof da chave do navegador, nas rotas protegidas. O cookie do app sozinho é recusado em `enforce` (BK-D30).
4. Um cookie de sessão roubado funciona em outro computador apenas até o cookie curto expirar (padrão 10 minutos), e nunca após uma renovação falha.
5. Navegadores sem DBSC recebem a página de "navegador não suportado" em `enforce`, ou passam e são contados em `monitor`.

## 10. O que uma implantação instancia

O load balancer, o WAF e a borda da própria organização continuam na frente. A suíte adiciona as partes abaixo; a maioria das implantações precisa de apenas algumas delas.

```mermaid
flowchart LR
    subgraph theirs["Já existe (mantido)"]
        lb["Load balancer / WAF / borda<br/>guarda a chave do certificado público do servidor"]
        legacy[("API ou app web legado")]
        idpx["IdP existente (opcional)"]
    end
    subgraph suite["Instanciado pela suíte"]
        px["1 · Proxy Possessio<br/>Envoy ou nginx + adapter<br/>+ possessio-gate"]
        kc["2 · Opcional: Keycloak + possessio-keycloak<br/>(padrão: passkey no gate,<br/>token do IdP existente)"]
        en["3 · possessio-enroll<br/>CSR + atestação"]
        subgraph pki["4 · possessio-pki"]
            dca["CA de dispositivos<br/>intermediária atual + próxima"]
            ica["CA de infraestrutura<br/>hops internos (borda → proxy)"]
            crl["CRL sem IDP, OCSP opcional"]
            kms[("HSM / KMS")]
        end
        redis[("5a · Redis<br/>jti, nonce, challenges,<br/>estado de refresh do DBSC")]
        pg[("5b · PostgreSQL<br/>registro de dispositivos e sessões, auditoria")]
        ops["6 · Operações<br/>inventário, alarmes 60/30/7,<br/>rotação, logs, métricas"]
        cli["7 · possessio CLI<br/>init, doctor"]
    end
    lb --> px --> legacy
    px --> redis
    px --> pg
    en --> pg
    en --> dca
    dca --> kms
    ica --> kms
    dca --> crl
    crl --> lb
    ica -. "certificados de hop" .-> lb
    ica -. "certificados de hop" .-> px
    kc --> px
    idpx -. "adapter" .-> px
    ops --> pki
    cli -. "gerar, diagnosticar" .-> suite
```

| Cenário | Conjunto mínimo | Por quê |
|---|---|---|
| API existente, somente DPoP | 1, 5a, 5b, 7 | O gate valida proofs e vincula a chave; o IdP existente emite `cnf.jkt` ou o gate vincula pelo registro |
| API existente, DPoP + mTLS de dispositivo | 1, 3, 4, 5a, 5b, 6, 7 | Adiciona certificados de dispositivo, enrollment e a CRL que a borda verifica |
| App web pronto com cookies | 1 (com DBSC), 5a, 5b, 7 | O gate termina o DBSC na frente do app |
| Login sem senha e step-up | 1, 3 | Passkey verificada pelo gate e vinculada a `dpop_jkt`; step-up no gate; sem serviço extra |
| Sem IdP capaz de vincular DPoP | 1 (padrão) ou adicionar 2 | O gate prende o aparelho em toda chamada; o Keycloak só entra se o cliente quiser que ele vire o IdP ou faça broker do existente |

O Redis guarda apenas estado que pode ser perdido (janelas de replay, challenges). O registro precisa de durabilidade e de trilha de auditoria, por isso fica no PostgreSQL (BK-A30..A33).

## 11. Quem guarda cada chave privada

A inspeção de TLS por um WAF não exige nenhuma chave de dispositivo. A borda decifra com a **própria chave de servidor**; ela verifica o dispositivo apenas com material **público**.

| Chave | Gerada em | Guardada por | Nunca entregue a |
|---|---|---|---|
| Chave DPoP do dispositivo | Secure Enclave / StrongBox / TPM | O dispositivo | Ninguém. Não exportável |
| Chave mTLS do dispositivo | Secure Enclave / StrongBox | O dispositivo | Ninguém. Apenas o CSR (chave pública) sai |
| Chave do certificado público do servidor (`api.example.com`) | HSM ou borda da organização | Load balancer / WAF / borda que termina o TLS do cliente (decifra para inspeção) | A CA de dispositivos, o gate |
| Chaves das intermediárias da CA de dispositivos | HSM / KMS | `possessio-pki` (e `possessio-crl` pelo mesmo HSM) | A borda, o gate, o serviço de enrollment |
| Chaves da CA de infraestrutura | HSM / KMS, separado da CA de dispositivos | `possessio-pki` | Dispositivos; nunca confiável para autenticação de cliente vinda da internet |
| Chaves de certificado de hop (borda → proxy, proxy → backend) | Cada hop | Cada hop | Outros hops |
| Chave de asserção do gate, chave de asserção da borda | KMS | Assinador do gate / da borda | Backends (eles recebem o JWKS público) |

A borda recebe apenas: a **cadeia** da CA de dispositivos (pública), a CRL (pública, assinada) e suas próprias chaves de servidor e de hop. Os dispositivos recebem apenas: os pins do certificado público de servidor da borda e o próprio certificado. A CA de dispositivos e a CA de infraestrutura são separadas para que um certificado de hop interno nunca possa se autenticar como dispositivo, e um certificado de dispositivo nunca possa se autenticar como hop (BK-A26).
