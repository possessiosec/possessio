# Roadmap

[English](roadmap.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-27 · o plano como foi escrito antes da implementação; o que existe hoje está em [docs/pt-BR/roadmap.md](../../docs/pt-BR/roadmap.md). A ordem vem das dependências e do risco: as partes que tornam seguras todas as partes seguintes vêm primeiro. Os tamanhos são estimativas relativas (S ≈ 1 a 2 semanas, M ≈ 3 a 5, L ≈ 6 a 10, para um mantenedor com apoio de agentes), **não compromissos**.

## Visão geral

```mermaid
flowchart LR
    M0["M0 · Contrato e núcleo<br/>modos, assertion, verifier"] --> M1["M1 · Gate + Envoy<br/>API existente, DPoP"]
    M1 --> M2["M2 · Enrollment + PKI<br/>mTLS de dispositivo"]
    M1 --> M3["M3 · Extensões do Keycloak"]
    M2 --> M4["M4 · Wizard, discovery,<br/>adapters, layouts L2–L4"]
    M3 --> M4
    M3 --> M5["M5 · Passkey"]
    M4 --> M6["M6 · DBSC para web legada"]
    M5 --> M6
    M4 --> M7["M7 · Adapters comerciais<br/>e console"]
    M4 --> M8["M8 · Atualização contínua<br/>canary e rollback"]
    M8 --> R
    M4 --> M9["M9 · Deceive (opcional)<br/>após aprovação jurídica e do SOC"]
    M4 --> M10["M10 · Guard: contratos<br/>e patches virtuais"]
    M7 --> M10
    M10 --> M11["M11 · Guard: tokens de fluxo<br/>e orçamentos"]
    M10 --> M12["M12 · Sensor de host<br/>(opcional)"]
    M12 --> M13["M13 · Fence: bloqueio por<br/>firewall pelo painel"]
    M4 --> M15["M15 · Telemetria e auditoria<br/>SIEM por syslog"]
    M5 --> M14["M14 · Re-onboarding com passkey<br/>e postura paranoia (opcional)"]
    M6 --> M14
    M10 --> M14
    M6 --> R["1.0 da suíte"]
    M7 --> R
```

Cada milestone termina com um release que pode ser adotado de forma independente. Um milestone só está concluído quando seus critérios de saída passam. As datas mudam, os critérios não.

## Milestones

| # | Escopo | Requisitos | Tamanho | Critérios de saída |
|---|---|---|---|---|
| M0 | Estender a suíte de contrato (modos, anti-downgrade, assertion, remoção de headers, timeout); modos e signer da assertion em `possessio-server`; verifier `possessio-context` primeiro para JVM e Kotlin | BK-X1..X22, BK-X30 | M | Casos de contrato escritos antes do código; servidor JVM passa; o verifier rejeita assertions adulteradas, expiradas, repetidas (replay) e de caminho errado; modelo formal atualizado para a regra de modo |
| M1 | `possessio-gate` com `ext_authz` e API HTTP de check; configuração de referência do Envoy (layout L1, perfis A e D); Redis e PostgreSQL (lado de leitura do registro); `init --profile lab` mínimo; verificações passivas do `doctor` | BK-E10..E23, BK-E44..E47, BK-E49, BK-L10..L14, BK-L20, BK-L21, BK-L25, BK-H10..H23 | L | Imagens assinadas, rootless, por digest desde o primeiro release (BK-H10..H23); API legada de exemplo protegida com DPoP em `monitor` e depois `enforce`, sem mudança de código; Redis fora do ar → 503, nada chega ao backend; duas instâncias do gate compartilham `jti`; `doctor` sinaliza `failure_mode_allow: true` |
| M2 | `possessio-enroll`, lado de escrita do registro e auditoria; `possessio-pki` com step-ca, duas intermediárias de dispositivo, CA de infraestrutura separada, CRL sem IDP (nativa ou `possessio-crl`); inventário e alarmes 60/30/7 | BK-A10..A15, BK-A20..A26, BK-A30..A33, BK-A40..A42 | L | Enrollment com attestation real em um dispositivo físico; CRL carregada pelo Envoy (BoringSSL) sem IDP; ensaio de rotação de I1 para I2 não quebra nenhum dispositivo; o gate não consegue alterar o estado do dispositivo |
| M3 | `possessio-keycloak`: consulta X.509 a partir de assertion assinada da borda, política de client para device binding, eventos de revogação | BK-I10..I14, BK-I20..I25, BK-I40..I45, BK-I50, BK-I51 | M | Um `x-ssl-client-cert` forjado nunca gera um token vinculado a certificado; chave desconhecida recebe apenas o scope de enrollment; a revogação encerra as sessões do Keycloak; testado nas duas últimas versões 26.x do Keycloak |
| M4 | Wizard e discovery; adapters de nginx e Kong; layouts L2, L3, L4 (CDN); `doctor --probe`; replay de `possessio.yaml`; versões resolvidas a partir de um canal assinado, `possessio.lock`, `upgrade`, mirror offline | BK-L15..L19, BK-L22..L24, BK-L26..L33, BK-E30, BK-E32, BK-E33, BK-E40..E43, BK-E48, BK-L40..L45 | L | O wizard mostra o recomendado vs. o atual antes de gerar; o discovery detecta um backend que não verifica e um CDN à frente; todo adapter passa no contrato; os probes tocam apenas hosts configurados |
| M5 | `possessio-passkey`: authenticator do Keycloak vinculado a `dpop_jkt`, step-up no gate para rotas legadas, registro com step-up e notificação | BK-W10..W30, BK-I30..I33 | M | Code resgatado com outra chave é recusado; assertion de step-up reutilizada para outra operação é recusada; passkey sincronizada em um novo dispositivo cai no scope de enrollment |
| M6 | `possessio-dbsc` terminado no gate para apps web legados; página para navegador não suportado; telemetria | BK-D10..D42 | M | O cookie de sessão copiado deixa de funcionar depois que o cookie curto expira; sessão nunca vinculada é contada em `monitor`; o logout revoga a sessão DBSC; versão do draft fixada |
| M7 | Repositório comercial: adapters para API gateways comerciais (perfil HTTP B primeiro), console (dashboards de rollout, inventário, fluxo de modos com aprovações); outros adapters de IdP conforme as capacidades permitirem; documentação em espanhol e chinês; no repositório aberto, o protocolo de sincronização do control plane com seu piso local (BK-R10..R17), que o console também usa | BK-E31, S-0008 , BK-R10..R17 | L | Os adapters comerciais passam no contrato aberto e não contêm lógica de validação; o console altera modos apenas pelo caminho auditado |
| M8 | `possessio-updater`: candidata semanal verificada, stack verde, smoke com dispositivo sintético, canary com gates de métricas (Argo Rollouts, Flagger ou pesos do Envoy), observação e rollback automático, três versões boas, freezes, freio humano por ambiente | BK-U10..U51 | L | Assinatura inválida ou CVE crítica é descartada; regressão de 5xx em 5 % faz rollback com um incidente; a produção promove a 100 % automaticamente por padrão e espera na etapa configurada quando o freio está ligado; rollback para uma versão com CVE crítica é recusado; migração incompatível é recusada |
| M9 | `possessio-deceive` (opcional, depois que o 1.0 for possível): desvio no gate com sinais de alta confiança, zona efêmera isolada, aprendizado de schema a partir do OpenAPI ou do `monitor`, dados sintéticos com semente e canaries, máquina de estágios adaptativa, circuit breaker de custo, métricas e exportação para SIEM | BK-V10..V42 | M | Desligado por padrão; o `monitor` não desvia nada e só promove para `enforce` quando a prontidão se confirma (BK-V16); a zona não tem rota para a produção; o limite de conexões retidas protege o tráfego real; a revisão de conteúdo não mostra instrução de hack-back; zero falsos positivos no piloto |
| M10 | Contratos e patches virtuais do `possessio-guard` (opcional, não bloqueia o 1.0): importação de OpenAPI e `possessio-guard.yaml`, compilador com RE2 e checagem de custo de CEL, recusa de ambiguidade com repasse dos bytes originais, `ext_proc` do Envoy para corpos com buffer, patches que só restringem com evidência, corpus de regressão, rebaixamento automático e validade, vínculo com o manifesto de release, aprendizado como proposta, importação de SARIF e JSON de pentest, Coraza/CRS opcional na frente | BK-G10..G15, BK-G20..G24, BK-G30..G35, BK-G40, BK-G50..G52, BK-G60..G66, BK-G70, BK-G71, BK-G80..G82, BK-G90..G92 | G | Testes GT-01..GT-21 e GT-25 escritos antes e verdes; corpus diferencial todo recusado; nenhum valor bruto nos logs; uma rota piloto roda `monitor` e depois `enforce` com zero recusas legítimas na janela; patch de um achado real vai da evidência a `enforce` só com assinatura humana; afrouxamento com uma assinatura recusado pelo gate; aperto aprendido sobe sozinho só com prontidão e volta sozinho num pico de recusas (GT-25) |
| M11 | Fluxo e orçamentos do `possessio-guard`: grafos de operação declarados, tokens de transição de uso único vinculados à sessão ou ao `jkt`, ao objeto e à próxima ação; retries idempotentes; step-up por transição; orçamentos por identidade, inclusive objetos distintos por janela | BK-F10, BK-F12..F14, BK-F20..F22 | M | Testes GT-22..GT-24 verdes; abas paralelas e deep links funcionam; o gate nunca repete uma etapa irreversível |
| M12 | `possessio-sensor` (opcional, não bloqueia a 1.0): binário Go estático em três camadas, descoberta, leitura de logs com redação, FIM com raiz Merkle, inventário de executáveis web e mapa arquivo → rota, envelopes assinados e encadeados por hash via mTLS de saída, indicadores de código no host por padrão (modo B) com virada automática e registrada para o coletor (modo A), coletor com verificação da cadeia e alarme de silêncio, atualização assinada | BK-N1, BK-N10..N91 | M | Testes NT-01..NT-26 verdes; três camadas compiladas no CI; um host piloto por camada reporta por duas semanas sem alarme causado pelo sensor |
| M13 | `possessio-fence` (opcional): comandos assinados buscados pelo host, escopo fixo, simulação com hash do plano, aplicar e confirmar, rollback por saúde, backends `nft`, `iptables` e `netsh`, cadeia de auditoria; detecção de bypass no sensor (BK-N100..N105) | BK-N100..N105, BK-N110..N125 | M | Testes NT-27..NT-41 verdes, NT-40 num `iptables` real; um bloqueio piloto aplicado, confirmado e desfeito pelo substituto do painel |
| M15 | Telemetria e auditoria (`go/telemetry`, `go/audit`, `possessio-telemetry`): um esquema de evento, lista de permissão e pseudônimos, barramento não bloqueante, trilha encadeada por hash com checkpoints Ed25519, exportação RFC 5424 por TLS, TCP ou UDP em JSON, CEF ou LEEF, API do painel para destinos, ingestores do Coraza, do Tetragon, do coletor e do log do gate | BK-T10..T77 | M | Testes TT-01..TT-22 verdes; um SIEM piloto recebe decisões, casamentos do WAF e alertas do Tetragon por TLS por duas semanas; com o SIEM fora a latência do gate não muda e os descartes são relatados; `verify-audit` encontra uma linha editada |
| M14 | Re-onboarding com passkey (opcional, não bloqueia a 1.0): postura no bundle com duas assinaturas para sair, opção no wizard e "estou sob ataque", RP WebAuthn no gate (variante 1A da S-0018), onboarding com respostas uniformes, código por e-mail pelo relay escolhido, adaptador de diretório de contas, vínculo de sessão, política de correlação, sinais S1..S8, página de navegador não suportado, fila de revisão | BK-O10..O94 | L | Testes OT-01..OT-34 escritos antes e verdes; uma aplicação piloto vai de `normal` → `paranoia` → `normal` com duas assinaturas; credential stuffing contra o login chega zero vezes na aplicação em `paranoia`; cookie da aplicação copiado é recusado; uma passkey não loga numa segunda conta com a política padrão |

Os itens de pesquisa R1 a R6 do [guard.md §16](guard.pt-BR.md#16-itens-de-pesquisa-fora-de-qualquer-marco) (WASM, atribuição de recursos por requisição, enforcement no host, DLP de resposta, capabilities de objeto, ajuste dos limites de prontidão) não entram em nenhum marco; tudo que precisa de arquivos, traces ou hooks de kernel no host do backend fica lá.

## Trabalho transversal em todo milestone

- Ameaças: cada milestone fecha as ameaças `ST-nn` que seus requisitos cobrem, com um teste por ameaça; a bateria ofensiva do laboratório é portada e executada contra a stack da suíte.
- Cadeia de suprimentos: SBOM, dependências fixadas com hashes, SCA bloqueante, código gerado por IA revisado. A partir do M1, toda imagem é mínima, rootless, assinada com SBOM e proveniência SLSA, e implantada por digest (BK-H10..H23). As regras de detecção em runtime saem no M2 (BK-H31).
- Base protegida na máquina da borda e do gate (S-0053): Tetragon provisório já; Shirudo como base completa quando rodar em kernel de distribuição e sair do pré-lançamento.
- Docs: inglês e pt-BR no mesmo commit; a matriz de compatibilidade é atualizada a cada versão testada de gateway, IdP e CA.
- Sem remoto e sem publicação até o mantenedor decidir.

## Riscos para o plano

| Risco | Efeito | Resposta |
|---|---|---|
| O step-ca não consegue omitir o IDP da sua CRL (**verificado** em 2026-11-28: ele sempre adiciona) | O M2 precisa do `possessio-crl` | `possessio-crl` feito em `go/pki` (`BuildCRL`, S-0015 §14) |
| As APIs de DPoP ou de client policy do Keycloak mudam entre releases | O M3 atrasa | Fixar em versões testadas; contrato por release |
| Backends que não conseguem adicionar um verifier são a maioria | Muitas exceções com header simples | Bibliotecas de verifier para mais stacks sobem na ordem; exceções expiram |
| O draft do DBSC muda de novo | Retrabalho no M6 | M6 por último antes do release; versão do draft fixada |
| A latência do perfil B não cabe em um gateway | Perfil embutido necessário | O discovery mede isso (BK-L29); o perfil C continua disponível |
