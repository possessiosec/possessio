# Cobertura do Possessio no MITRE ATT&CK e no CWE

[English](attack-cwe-coverage.md) · **Português (Brasil)**

> Rascunho 0.1.0. Catálogos usados: **ATT&CK v20.1** (Enterprise e Mobile; ver a [história de versões](https://attack.mitre.org/resources/versions/)) e **CWE 5.0** ([anúncio](https://cwe.mitre.org/news/)), com a marca da [CWE Top 25 de 2025](https://cwe.mitre.org/top25/). Fontes do lado do Possessio: o [modelo de ameaças](threat-model.pt-BR.md) e as tabelas de ameaça de cada módulo (495 ameaças `ST-*`), a [rastreabilidade de ameaças](threat-traceability.pt-BR.md), o modelo formal em `formal/` (319 teoremas Lean), a bateria ofensiva (`go/battery`, `go/sensor/battery`, 210 casos `BAT-*`) e a bateria de aplicações legadas do laboratório (seis aplicações vulneráveis atacadas sem e com o Possessio na frente).

## 1. Como ler

O ATT&CK descreve o que o atacante faz; o CWE descreve a fraqueza que ele explora. O Possessio não corrige a aplicação. Ele fica na frente dela (e, opcionalmente, no servidor dela) e muda o que cada técnica consegue fazer. Por isso cada linha diz **como** a técnica é coberta, **por qual camada**, **com que grau** e **com que evidência**.

**Camadas**

| Camada | O que faz | Onde está |
|---|---|---|
| Gate de posse | Exige prova de posse de chave: DPoP (RFC 9449), certificado de dispositivo por mTLS (RFC 8705), passkey, DBSC, assinatura do navegador por Service Worker e atestação do aparelho. Token ou cookie copiado sem a chave não serve. | `go/gate`, SDKs, `go/passkey`, `go/dbsc`, `go/bsig`, `go/attest` |
| Borda | WAF (Coraza com OWASP CRS), limites de camada 7, desafio anti-robô, endurecimento da borda contra exploração, patches virtuais com prazo | `go/waf`, `go/l7`, `go/challenge`, `deploy/envoy` |
| Guard ("Escudo") | Contrato positivo de rotas e campos aprendido do tráfego legítimo, patches virtuais que só restringem | `go/guard` |
| Engano | Desvia quem já foi pego atacando para uma zona falsa, isolada e sem dados reais | `go/deceive` |
| Host | Sensor somente leitura no servidor legado, fence (firewall que fecha o desvio do gate), contenção de saída e web root que se cura, perfil AppArmor aprendido | `go/sensor`, `possessio-fence`, `possessio-tracer` |
| Telemetria | Trilha de auditoria encadeada por hash, exportação ao SIEM com redação, histórico por dispositivo | `go/telemetry`, `go/audit`, `go/history` |
| Shirudo | Base protegida obrigatória na máquina da borda e do gate (S-0053, BK-PB01..BK-PB08): o instalador e o `start.sh` recusam um host sem ela. Base completa: o Shirudo com os upatches da suíte recusa com `EPERM` exec e conexões de saída de `envoy`, `possessio-gate` e `possessio-waf` (ST-620, ST-621). Base provisória nos hosts onde o Shirudo não roda: Tetragon, primeiro em monitor, depois em enforce, que mata o processo em vez de recusar a chamada. Nesta versão, sem execução contra um Shirudo real nem compilação e assinatura com o ferramental dele (BK-PB02, BK-PB04 parcial). No servidor web legado a base é opcional: dois upatches confinam o servidor web e seus descendentes (BK-PB09 parcial, ST-627, ST-628) e o sensor relata se o host está pronto e para qual versão migrar (BK-PB10, BK-PB11); o perfil aprendido do `possessio-tracer shirudo` vira contenção do worker no kernel (exec, escrita na raiz web, sockets, saída) e uma trava de entrada que só deixa a borda chegar à aplicação, primeiro em observação e bloqueio só depois da janela ([shirudo-legacy.pt-BR.md](shirudo-legacy.pt-BR.md), BK-SL01..BK-SL41, ST-746..ST-757) | `deploy/container/install.sh`, `deploy/hardening/shirudo/`, `deploy/hardening/tetragon/` |

**Grau**

- **Previne**: a técnica não alcança o efeito na rota ou no componente protegido.
- **Neutraliza o uso**: o atacante ainda pode roubar o artefato (token, cookie), mas não consegue usá-lo.
- **Contém**: a técnica pode funcionar, mas o dano fica limitado (sandbox, saída fechada, cura).
- **Detecta**: a técnica funciona e deixa sinal confiável (alarme, evento no SIEM, trilha à prova de edição).
- **Parcial**: cobre parte dos casos; a coluna "Limite" diz o que fica de fora.
- **Não cobre**: fora do escopo, dito no modelo de ameaças.

**Evidência**

- **Lean**: há teorema no modelo formal sobre a regra (prova de propriedade do modelo, não do código byte a byte).
- **Bateria**: um caso da bateria ofensiva ataca a ameaça.
- **Teste**: testes citam a ameaça ou as regras que a mitigam (rastreabilidade).
- **Lab**: a bateria de legados mediu a técnica contra aplicações reais vulneráveis.
- **Só desenho**: especificado, não implementado na main.

Uma ameaça citada por teste mostra que alguém testou pensando nela, não que o teste baste (a própria rastreabilidade avisa isso).

## 2. Números da bateria de legados (Lab)

Seis aplicações vulneráveis (DVWA, Juice Shop, WebGoat, bWAPP, Mutillidae, Struts2), cada uma atacada pelas mesmas ferramentas sem e com o Possessio na frente, com um usuário legítimo usando a aplicação ao mesmo tempo.

| Medida | Sem Possessio | Com Possessio |
|---|---|---|
| Ataques manuais com evidência na resposta | 28 de 34 passaram | **3 de 34** passaram |
| sqlmap | injetou e leu dados em 3 aplicações | recusado em todas |
| nuclei, achados altos ou críticos | 3 | 0 |
| ffuf, caminhos achados (DVWA) | 8 | 0 |
| Quedas da aplicação durante a rodada | 8 (Juice Shop 4, Struts2 4) | 0 |

Os três que passaram com o Possessio são as lacunas mais concretas deste documento: **injeção de comando** na DVWA, **IDOR** no carrinho de outro usuário da Juice Shop e o **diretório `/ftp` exposto** da Juice Shop (§7). O usuário legítimo funcionou em 100 % na DVWA, WebGoat e bWAPP; em Mutillidae (14 %), Struts2 (67 %) e Juice Shop (84 %) houve recusa de tráfego legítimo, que é o custo a acertar antes de vender bloqueio por padrão.

## 3. ATT&CK Enterprise

O v19 dividiu a antiga Defense Evasion em **Stealth** (TA0005) e **Defense Impairment** (TA0112); as linhas abaixo já usam os IDs novos (por exemplo T1685 e T1689).

### 3.1 Gate de posse

| Tática | Técnica | Como o Possessio cobre | Grau | Evidência | Ameaças |
|---|---|---|---|---|---|
| Lateral Movement | T1550.001 Application Access Token | Token vinculado à chave (`cnf.jkt` ou `cnf.x5t#S256`); toda chamada traz prova DPoP assinada pela chave do aparelho ou o certificado mTLS dele; `Bearer` de token vinculado é recusado em qualquer modo | Previne | Lean (`jkt_identifies_key`, `foreign_key_proof_denied`, `enforce_allows_only_proven`), Bateria (BAT-GATE, BAT-ADP), vetores compartilhados, catálogo de conformidade | T1, T2, T6, ST-02, ST-116, ST-349 |
| Lateral Movement | T1550.004 Web Session Cookie | Cookie da aplicação sozinho nunca autoriza rota protegida em `enforce`: DBSC prende a sessão à chave do navegador; assinatura por Service Worker (RFC 9421) prende o cookie à chave que o usou primeiro | Previne (Parcial: janela entre login e vínculo, navegadores sem DBSC) | Lean (`app_cookie_alone_never_authorizes`, `bound_cookie_never_rebinds`), Bateria (BAT-POS-08..11) | ST-16, ST-126, ST-490..ST-496 |
| Credential Access | T1528 Steal Application Access Token | O roubo continua possível; o token roubado não serve sem a chave, que não sai do Secure Enclave ou StrongBox | Neutraliza o uso | Igual a T1550.001 | T1, T18 |
| Credential Access | T1539 Steal Web Session Cookie | Igual a T1550.004 | Neutraliza o uso (Parcial) | Igual a T1550.004 | ST-16, ST-490, ST-492 |
| Credential Access | T1557 Adversary-in-the-Middle | Prova DPoP amarrada a método e URL (`htm`, `htu`) e ao token (`ath`); mTLS do aparelho; passkey amarrada à origem | Previne | Lean (`context_bound_to_request`), Teste | T3, T4, T5, ST-120 |
| Credential Access | T1111 Multi-Factor Authentication Interception | Na postura `paranoia`, passkey resistente a phishing na frente do login legado; um proxy de phishing em tempo real não consegue registrar a passkey dele como da vítima | Previne (Parcial: fora de `paranoia`, o legado segue com o fator dele) | Lean, Teste | ST-118, ST-120 |
| Credential Access | T1606.001 Web Cookies (Forge Web Credentials) | A asserção que o gate entrega ao backend é JWS curta (≤ 30 s) com chave em KMS ou HSM; o adaptador apaga cabeçalhos de identidade que vêm do cliente | Previne | Lean (`identity_stripped_before_backend`, `context_lifetime_at_most_30s`), Bateria (BAT-ADP-02, BAT-ADP-08) | ST-02, ST-03, ST-04, ST-181 |
| Credential Access | T1649 Steal or Forge Authentication Certificates | CAs separadas para aparelho e infraestrutura, chaves de CA não exportáveis, CRL com número monótono, atestação antes da emissão | Previne | Lean (`regression_refused`), Bateria (BAT-PKI-05, BAT-ENR) | ST-36, ST-37, ST-190, ST-193 |
| Persistence | T1098.005 Device Registration | Um só escritor no registro de aparelhos; atestação antes de emitir certificado; registrar passkey pede sessão vinculada ao aparelho mais step-up | Previne | Lean (`step_up_of_other_operation_never_registers`), Bateria (BAT-ENR-17, BAT-POS-05..07) | ST-14, ST-25, ST-190 |
| Defense Impairment | T1689 Downgrade Attack | Rebaixar DPoP para `Bearer` é recusado; o modo de uma rota não pode ser escolhido pelo cliente e `monitor` expira sozinho; algoritmos fracos (`none`, HS256, RSA curta, SHA-1) recusados | Previne | Lean (`anti_downgrade_every_mode`, `client_cannot_choose_mode`, `relaxed_mode_expires`, `weak_signature_rejected`) | T2, T7, ST-10, ST-11, ST-223 |
| Defense Impairment | T1685 Disable or Modify Tools (sobre o próprio gate) | Gate fora do ar ou com erro falha fechado; o adaptador nunca transforma erro em permissão | Previne | Lean (`gate_unavailable_fails_closed`, `adapter_forwards_only_allow`), Bateria (BAT-ADP) | ST-05, ST-161 |
| Initial Access | T1078 Valid Accounts | Senha válida sozinha não basta em rota `dpop+device`: precisa do aparelho registrado daquele usuário; em `paranoia`, precisa da passkey | Previne (Parcial: rotas só com token e legado fora do gate) | Lean (`device_pass_needs_bound_subject`, `registered_subject_needs_own_device`), Bateria | ST-116, ST-118 |
| Credential Access | T1040 Network Sniffing | mTLS em todo salto interno e recusa de configuração em texto claro | Previne | Bateria | ST-47, ST-180, ST-184 |

### 3.2 Borda, guard e engano (proteção de aplicação legada)

| Tática | Técnica | Como o Possessio cobre | Grau | Evidência | Ameaças |
|---|---|---|---|---|---|
| Reconnaissance | T1595.002 Vulnerability Scanning, T1595.003 Wordlist Scanning | WAF detecta scanners; o guard recusa rota fora do contrato; limites de taxa; quem já foi pego vai para a zona de engano | Detecta e Contém | Lab (nuclei: 96 % dos pedidos desviados, achados altos 3 → 0; ffuf: 8 → 0 caminhos), Bateria (BAT-WAF) | ST-136, ST-137 |
| Initial Access | T1190 Exploit Public-Facing Application | WAF com CRS em toda rota; recusa de ambiguidade de parser em vez de normalizar; regras de borda para falhas públicas de produtos de backend; patch virtual assinado com prazo e que só restringe | Previne (Parcial: injeção de comando passou na DVWA) | Lab (28 → 3 de 34), Lean (`patch_only_restricts`, `unreadable_body_denies`), Bateria (BAT-WAF), Teste | ST-64, ST-117, ST-138, ST-720..ST-723, ST-740, ST-741, ST-744 |
| Persistence | T1505.003 Web Shell | O WAF bloqueia o upload; o guard bloqueia a execução por rota desconhecida; o sensor vê arquivo novo; com o web root congelado, o arquivo vai para quarentena e o original volta | Previne, Detecta e Contém | Lab (upload e execução bloqueados na DVWA), Teste (NT-90..NT-98 em contêiner), Bateria (BAT-SEN) | ST-85, ST-335, ST-336 |
| Execution | T1059.004 Unix Shell | Perfil AppArmor positivo aprendido para a aplicação nega `sh`; regras Tetragon detectam shell em serviço tier-0 | Previne (com perfil em `enforce`) e Detecta | Teste | ST-42, ST-580..ST-595 |
| Credential Access | T1110.003 Password Spraying, T1110.004 Credential Stuffing | Limites por endereço, certificado e aparelho; prova de trabalho sob ataque; pontuação de robô; o fluxo de reonboard não vira oráculo de credencial e tem atraso mínimo | Parcial | Teste | ST-119, ST-262, ST-263, ST-290 |
| Credential Access | T1621 Multi-Factor Authentication Request Generation | Envio de códigos limitado por conta e por origem | Previne | Teste | ST-123 |
| Stealth | T1696 Anti-Automation Evasion | Desafio próprio e pontuação de robô por sinais do servidor (TLS, rede, ritmo) | Parcial: fazendas de GPU, solucionadores por IA e cópia de handshake TLS passam | Teste | ST-263, ST-268, ST-274 |
| Impact | T1499.002, T1499.003, T1499.004 Endpoint Denial of Service | Baldes por endereço, certificado e aparelho; tetos de corpo e de tempo; RE2 apenas, limites de profundidade e tamanho; postura `paranoia` que só aperta | Previne (Parcial: botnet abaixo de cada balde chega ao backend; limites de slowloris, HTTP/2 e workers presos conferidos na configuração por BAT-DOS-01..04, não sob carga) | Lab (8 → 0 quedas), Teste, Bateria | ST-68, ST-290, ST-295, ST-296, ST-299 |
| Impact | T1498 Network Denial of Service | Fora: camadas 3 e 4 ficam com o provedor de rede | Não cobre | — | — |
| Impact | T1565.002 Transmitted Data Manipulation | Assinatura do navegador cobre `Content-Digest`, método, URL e hora; mTLS | Previne | Teste | ST-493, ST-495 |
| Impact | T1491.002 External Defacement | Web root congelado se cura: arquivo alterado vai para quarentena e o legítimo volta | Contém | Teste (NT-90..NT-98) | ST-335..ST-338 |
| Collection | T1213 Data from Information Repositories, T1119 Automated Collection (IDOR por enumeração) | Canários de dono no conteúdo da resposta (S-0038, opcional, desligado por padrão, observa primeiro) e tetos de saída por rota e aparelho (S-0034, só desenho) | Parcial / Só desenho | Lab: IDOR no carrinho da Juice Shop **passou** | ST-72, ST-340..ST-348, ST-300..ST-309 |
| Lateral Movement | T1210 Exploitation of Remote Services (da borda comprometida para CA, KMS, Redis, PostgreSQL) | mTLS e política de rede negando por padrão; serviços tier-0 em nós separados | Contém | Teste | ST-226, ST-47 |
| Execution | T1698 Indirect Prompt Injection, T1699 Direct Prompt Injection (contra a redação assistida por IA) | A IA não tem chave nem caminho de deploy; o compilador prova que um patch só restringe; assinatura humana | Previne o efeito | Lean (`patches_never_widen_contract`), Bateria | ST-66, ST-86, ST-327 |

### 3.3 Host, contenção e telemetria

| Tática | Técnica | Como o Possessio cobre | Grau | Evidência | Ameaças |
|---|---|---|---|---|---|
| Privilege Escalation | T1611 Escape to Host | Contêineres rootless e somente leitura, capacidades removidas, seccomp (inclusive SCTP e AF_ALG), LSM | Contém | Teste (ST-742 citado por 6 testes) | ST-41, ST-183, ST-225, ST-742 |
| Command and Control | T1105 Ingress Tool Transfer, T1071.001 Web Protocols | Saída do servidor legado fechada nos destinos que ele comprovadamente usa | Contém | Bateria (BAT-FEN), Teste (NT-90..NT-98) | ST-330..ST-333 |
| Exfiltration | T1041, T1048, T1567 | Mesma saída fechada | Contém (Parcial: exfiltração por destino permitido, como o relay de e-mail ou o DNS) | Bateria | ST-332 |
| Exfiltration | T1030 Data Transfer Size Limits | Vazamento lento e pequeno abaixo de todo teto passa, dito na spec | Não cobre | — | ST-304 |
| Stealth | T1070 Indicator Removal | Trilha local encadeada por hash; remoção, troca e edição detectadas; exportação ao SIEM; congelamento de evidência por aparelho | Detecta | Lean (`tamper_detected`, `removal_detected`, `swap_detected`), Bateria (BAT-TEL) | ST-145, ST-155, ST-403 |
| Defense Impairment | T1685 Disable or Modify Tools | Silêncio do sensor vira alarme; cortar destinos do SIEM vira alarme; queda forçada para o modo A aparece em cada heartbeat | Detecta | Lean, Bateria (BAT-SEN, BAT-TEL) | ST-77, ST-90, ST-148 |
| Defense Impairment | T1685.006 Clear Linux or Mac System Logs | Leitura quase em tempo real e evento `truncated` em qualquer encolhimento | Detecta | Bateria | ST-87 |
| Defense Impairment | T1685.004 Disable or Modify Linux Audit System Log | Desligar auditd ou o tracer durante o aprendizado | Parcial, sem teste | — | ST-237 |
| Defense Impairment | T1685.007 Impair Autonomous Defenses | Igual à linha de prompt injection: o achado envenenado não ganha poder | Previne o efeito | Lean, Bateria | ST-66, ST-86 |
| Defense Impairment | T1686 Disable or Modify System Firewall | O fence confere a regra a cada ciclo e reaplica; recarga do firewall vira evento | Detecta e corrige | Lean, Bateria (BAT-FEN) | ST-97, ST-207 |
| Defense Impairment | T1687 Exploitation for Defense Impairment | Segunda verificação atrás da primeira, sandbox do processo que quebrou, prazos de correção e patch virtual para CVE da borda | Contém | Lean (certificado de borda), Teste | ST-220..ST-229, ST-743 |
| Defense Impairment | T1689 Downgrade Attack (atualização e canal) | Lock recusa versão mais antiga; rollback só até N-2 sem CVE crítica; bundle do plano de controle com versão monótona | Previne | Lean (`rollback_refused`, `run_monotone`), Bateria (BAT-SYNC) | ST-44, ST-48, ST-53, ST-170 |
| Initial Access | T1195.002 Compromise Software Supply Chain (da própria suíte) | Imagens por digest, assinadas, com proveniência verificada; índice assinado com validade; cosign fixado | Previne | Bateria, Teste | ST-40, ST-44, ST-182, ST-200, ST-367 |
| Credential Access | T1552.001 Credentials In Files, T1552.004 Private Keys | KMS ou HSM para chaves; referências no lugar de valores; aviso e aceite explícito de chave em software; redação de logs | Parcial | Teste | ST-46, ST-470..ST-482 |

## 4. ATT&CK Mobile (SDKs)

| Tática | Técnica | Como o Possessio cobre | Grau | Evidência | Ameaças |
|---|---|---|---|---|---|
| Credential Access | T1635 Steal Application Access Token | Token vinculado à chave de hardware; roubo não serve | Neutraliza o uso | Lean, Bateria, vetores nos três SDKs | T1, ST-98 |
| Credential Access | T1634.001 Keychain, T1409 Stored Application Data | Chave em Secure Enclave ou StrongBox, `ThisDeviceOnly`, fora do backup; `ReinstallGuard` | Previne a extração | Teste nos SDKs | T18 |
| Credential Access, Collection | T1638 Adversary-in-the-Middle | mTLS com chave do aparelho e DPoP amarrado à URL | Previne | Lean, Teste | T4, T11 |
| Stealth | T1630.003 Disguise Root/Jailbreak Indicators | Atestação (App Attest, Key Attestation) verificada no servidor antes de emitir certificado; emulador e chave só em software recusados | Parcial (detecta no registro; não no uso posterior) | Teste | ST-190, ST-210..ST-216 |
| Stealth | T1655 Masquerading, T1577 Compromise Application Executable | Evidência de outro app ou de ambiente de desenvolvimento recusada | Previne no registro | Teste | ST-211, ST-212 |
| Initial Access | T1474.003 Compromise Software Supply Chain (bundle JS ou Dart) | O binding não assina nada fora da origem fixada no nativo; sem exportação de chave | Contém | Teste | ST-98, ST-103 |
| Stealth | T1617 Hooking | Frida lê o tráfego, mas a chave fica no hardware e o token é curto | Parcial | Teste | ST-107 |
| Privilege Escalation | T1404 Exploitation for Privilege Escalation | Aparelho com root usado em tempo real pelo atacante usa a chave no lugar | Não cobre (fora do escopo) | — | docs/security.md |

## 5. CWE (versão 5.0)

`★` marca as fraquezas da CWE Top 25 de 2025.

### 5.1 Gate de posse

| CWE | Nome | Como | Grau | Evidência |
|---|---|---|---|---|
| CWE-294 | Authentication Bypass by Capture-replay | `jti` único por chave na janela, `iat`, nonce do servidor, `jti` gravado só depois de todas as checagens | Previne | Lean (`bad_signature_rejected_early`, `replayed_jti_enforce_never_forwards`, `context_replay_rejected`) |
| CWE-290 | Authentication Bypass by Spoofing | Cabeçalho de certificado (XFCC) aceito só do salto da borda autenticado por mTLS; identidades apagadas antes da checagem | Previne | Lean (`cert_header_only_from_edge`), Bateria (ST-160) |
| CWE-940 | Improper Verification of Source of a Communication Channel | Gate autentica quem o chama; endereço de loopback ou IP de pod não vale como borda | Previne | Bateria (ST-162) |
| CWE-288 | Authentication Bypass Using an Alternate Path or Channel | Backend alcançável só pelo adaptador; o sensor detecta desvio e o fence fecha a porta | Previne (com fence) e Detecta | Lean (fence), Bateria (BAT-FEN) |
| CWE-306 ★ | Missing Authentication for Critical Functionality | O gate põe autenticação por posse na frente de rota que não tinha | Previne | Lean, Bateria |
| CWE-304 | Missing Critical Step in Authentication | Token sem `sub` em rota de aparelho é recusado | Previne | Lean (`verified_token_without_sub_denied`), Bateria (ST-116) |
| CWE-347 | Improper Verification of Cryptographic Signature | ES256 apenas; `jwk` público P-256 na curva; `crit` recusado | Previne | Lean, vetores, conformidade |
| CWE-757 | Selection of Less-Secure Algorithm During Negotiation | Sem `none`, sem HMAC, sem RSA curta ou SHA-1 no certificado | Previne | Lean (`weak_rsa_rejected`, `ed25519_rejected`) |
| CWE-807 | Reliance on Untrusted Inputs in a Security Decision | Modo e release nunca vêm do cliente | Previne | Lean (`client_cannot_choose_mode`) |
| CWE-295, CWE-296, CWE-299 | Validação de certificado, cadeia e revogação | Âncora só na CA de aparelho, raiz embutida na evidência recusada, CRL monótona | Previne | Lean (`no_device_ca_anchor_rejected`, `regression_refused`), Bateria (BAT-PKI) |
| CWE-636 | Not Failing Securely ("failing open") | Gate, WAF e adaptador falham fechado | Previne | Lean (`gate_unavailable_fails_closed`, `fail_closed_enforce`), Bateria |
| CWE-1188 | Initialization of a Resource with an Insecure Default | Modo padrão `enforce`; `monitor` com dono e validade de no máximo 30 dias | Previne | Lean (`default_is_enforce`, `relaxed_mode_lasts_at_most_30_days`) |
| CWE-178, CWE-41, CWE-180 | Caixa, equivalência de caminho, validar antes de canonizar | Um normalizador só; escapes inválidos recusados; o caminho aceito é o mesmo que o backend lê | Previne | Lean (`accepted_path_same_for_backend`), Bateria (ST-115) |
| CWE-522 | Insufficiently Protected Credentials | Credencial vira chave não exportável mais token curto vinculado | Previne | Teste nos SDKs |
| CWE-308, CWE-1390 | Use of Single-factor Authentication, Weak Authentication | Passkey na frente do login legado em `paranoia` | Previne (Parcial) | Teste |
| CWE-319 | Cleartext Transmission of Sensitive Information | Recusa de Redis ou PostgreSQL sem TLS em produção | Previne | Bateria (ST-180) |
| CWE-352 ★ | Cross-Site Request Forgery (console) | Checagem de origem e token na console | Previne | Teste |

### 5.2 Borda, guard, engano e host

| CWE | Nome | Como | Grau | Evidência |
|---|---|---|---|---|
| CWE-89 ★ | SQL Injection | WAF com CRS; guard | Previne | Lab (sqlmap recusado nas 6) |
| CWE-79 ★ | Cross-site Scripting | WAF com CRS | Previne (Parcial: XSS já dentro da página usa a chave no lugar, ST-104) | Lab |
| CWE-22 ★ | Path Traversal | WAF; normalização única | Previne | Lab (LFI bloqueado) |
| CWE-434 ★ | Unrestricted Upload of File with Dangerous Type | WAF bloqueia upload; guard bloqueia execução; web root se cura | Previne e Contém | Lab |
| CWE-917, CWE-94 ★ | Expression Language Injection, Code Injection | WAF; regras de borda para cadeias públicas (IIS, OGNL) | Previne | Lab (Struts2 3 → 0), Teste (ST-723) |
| CWE-78 ★ | OS Command Injection | WAF com CRS; perfil AppArmor nega o shell; regra 18043 da plataforma `php` recusa encadeamento curto de comando em enforce (BK-WAF51) | **Parcial**: passou na DVWA antes do BK-WAF51; falta rodar de novo o DVWA no laboratório | Lab, Bateria (BAT-WAF-30) |
| CWE-639 ★, CWE-862 ★ | IDOR, Missing Authorization | Fora do escopo do gate (o backend decide autorização); canários de conteúdo propostos | **Parcial / Só desenho**: IDOR passou na Juice Shop | Lab |
| CWE-552 | Files or Directories Accessible to External Parties | Contrato de rotas, quando em `enforce`, recusa rota desconhecida | **Parcial**: `/ftp` da Juice Shop passou (estava no tráfego aprendido) | Lab |
| CWE-444, CWE-436 | Request Smuggling, Interpretation Conflict | Recusa de ambiguidade (CL+TE, chaves duplicadas, charset, multipart, poluição de parâmetro) | Previne | Bateria (BAT-WAF), Teste |
| CWE-235 | Improper Handling of Extra Parameters | Recusa de pedido além do limite de argumentos que o WAF inspeciona | Previne | Teste (ST-740) |
| CWE-125 ★, CWE-787 ★ | Leitura e escrita fora dos limites em servidores de backend e da borda | Regras de borda (ranges, Brotli) e prazo de correção | Previne | Teste (ST-720, ST-743) |
| CWE-58 | Path Equivalence: Windows 8.3 Filename | Nome curto 8.3 recusado na borda | Previne | Teste (ST-721) |
| CWE-770 ★, CWE-400 | Recursos sem limite | Baldes, tetos de corpo e de tempo, limites de profundidade | Previne (Parcial) | Lab, Teste |
| CWE-1333 | Inefficient Regular Expression Complexity | Só RE2; custo de CEL limitado na compilação | Previne | Lean, Teste |
| CWE-307 | Improper Restriction of Excessive Authentication Attempts | Limites e desafio em rotas de login | Previne (Parcial) | Teste |
| CWE-208 | Observable Timing Discrepancy | Atraso mínimo no passo de credenciais do reonboard | Previne | Teste (ST-262) |
| CWE-348 | Use of Less Trusted Source | `X-Forwarded-For` só do salto autenticado | Previne | Spec, sem teste (ST-291) |
| CWE-918 ★ | Server-Side Request Forgery | No host, a saída fechada não leva a lugar nenhum; na console, `validate` não é scanner | Contém | Bateria, Teste |
| CWE-841 | Improper Enforcement of Behavioral Workflow | Sinal de caminho aprendido (só sinal, sem resposta graduada); tickets de formulário só no desenho | Detecta (Parcial) | Teste |
| CWE-117, CWE-93 | Log Injection, CRLF | Escape de quebra de linha e delimitadores antes do SIEM | Previne | Bateria (ST-142) |
| CWE-532 | Sensitive Information in Log File | Token, prova, cookie e corpo nunca saem; valores da WAF redigidos | Previne | Lean, Bateria (ST-139, ST-144) |
| CWE-778, CWE-354 | Insufficient Logging, Integrity Check | Trilha encadeada e alarme de cegueira | Detecta | Lean, Bateria |
| CWE-494 | Download of Code Without Integrity Check | Assinatura, digest e proveniência antes de rodar | Previne | Bateria, Teste |
| CWE-1395 | Dependency on Vulnerable Third-Party Component | Prazos por severidade e patch virtual até o binário corrigido chegar | Contém | Teste |
| CWE-250, CWE-269 | Privilégio desnecessário | Contêineres sem root; sensor sem privilégio; o que precisa de root é separado e opcional | Contém | Teste |
| CWE-1427 | Improper Neutralization of Input Used for LLM Prompting | Conteúdo de achados tratado como não confiável; IA sem chave nem deploy | Previne o efeito | Lean, Bateria |

## 6. O que fica de fora, por desenho

Estes itens já estão em "o que a suíte não protege" do modelo de ameaças e aparecem aqui só com o ID do catálogo:

- Backend comprometido ou com erro de autorização (CWE-862, CWE-863, CWE-639): o Possessio pode detectar parte da enumeração, não corrigir.
- Aparelho com root ou jailbreak dirigido pelo atacante (Mobile T1404, T1617, T1516): a chave é usada no lugar.
- Malware no computador agindo dentro da sessão vinculada (T1185 Browser Session Hijacking).
- Phishing do próprio pedido de autorização, quando o atacante inicia `/authorize` com a chave dele (T1566.002). Em rota `dpop+device` a chave dele não é aparelho registrado da vítima e o pedido é recusado; em rota só com token, não.
- Negação de serviço de rede (T1498) e vazamento lento abaixo dos tetos (T1030).

## 7. Lacunas e o que mais dá para cobrir, por custo e impacto

A rastreabilidade contava 172 ameaças sem teste automatizado quando este mapa foi escrito (47 delas com risco avaliado); depois dos itens 1 a 5 abaixo, conta 157. As que mais importam para ATT&CK e CWE estão abaixo, em ordem de prioridade.

| # | Lacuna | ATT&CK / CWE | Custo | Impacto | O que fazer |
|---|---|---|---|---|---|
| 1 | Injeção de comando passou na DVWA | T1190, T1059.004 / CWE-78 | Baixo | Alto | **Feito:** regra 18043 da plataforma `php` (BK-WAF51) recusa `;id`, `&&id`, `|w`, `$(id)`; BAT-WAF-30. Falta rodar de novo o DVWA no laboratório |
| 2 | Testes do gate que faltam: passkey como persistência (ST-14), step-up reaproveitado (ST-15), cookie roubado antes do vínculo (ST-16 só tem Lean) | T1098.005, T1550.004 / CWE-294, CWE-837 | Baixo | Alto (é o núcleo do gate) | **Feito:** BAT-POS-01..11; BK-W20 prende o step-up à operação de cadastro; BK-D22 primeiro vínculo DBSC vale; 7 teoremas Lean |
| 3 | Campo de técnica ATT&CK e CWE nos eventos do SIEM | todas | Baixo | Alto para o SOC | **Feito:** atributos `attack` e `cwe` de uma tabela fixa (BK-T15) |
| 4 | Login da console por OIDC sem teste (token forjado, mix-up, replay) | T1606, T1550.001 / CWE-347, CWE-346 | Baixo a médio | Alto | **Feito:** ST-420..427 todas citadas por testes; casos novos de descoberta hostil e de vazamento de código ou token |
| 5 | DoS de camada 7 sem teste: botnet abaixo do balde, slowloris, HTTP/2 rapid reset, workers presos, disjuntor do WAF | T1499.002, T1499.003 / CWE-400, CWE-770 | Médio | Alto | **Feito na configuração:** BAT-DOS-01..04 conferem a borda de referência com mutações negativas; a medição com carga em `deploy/lab/l7` segue a de 2026 |
| 6 | IDOR e coleta em massa | T1213, T1119 / CWE-639, CWE-862 | Médio | Alto (duas da Top 25) | Ligar a S-0038 (canários) onde há contas e implementar a metade de volume (S-0034); medir de novo no carrinho da Juice Shop |
| 7 | Arquivo e diretório expostos que entram no aprendizado | CWE-552, CWE-548 | Baixo | Médio | Aberto: precisa de aprendizado de rotas no produto com aprovação de pessoa (lacuna L16 do laboratório); o aprendiz do laboratório aprova sozinho o que o usuário legítimo navega |
| 8 | Aprendizado de perfil do host sem teste (envenenado, caminho raro, rebaixamento do auditd) | T1685.004 / CWE-1188 | Médio | Médio | Os testes de S-0051 cobrem parte; amarrar ST-230..ST-246 a eles ou marcá-las como substituídas |
| 9 | Resposta graduada do sinal de caminho, custo ao atacante e inserção em página só no desenho; labirinto em branch | T1595, T1190 / CWE-841 | Médio | Médio | Seguir a fila da CI para o labirinto; implementar os tickets de formulário primeiro (barram exploit pronto) |
| 10 | Base protegida conferida só contra um stub e um BPF LSM comum | T1068, T1611, T1059.004 / CWE-269 | Médio | Alto | Rodar o `install.sh check` contra um Shirudo real e compilar e assinar os upatches com o ferramental dele (BK-PB02, BK-PB04, BK-PB09) |
| 11 | Uso em tempo real em aparelho com root | Mobile T1404, T1617 | Alto | Médio | Step-up por operação com passkey e atestação recente nas operações de valor; fica como trabalho futuro |
