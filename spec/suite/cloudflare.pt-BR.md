# Integração com a Cloudflare: plano por etapas na console

[English](cloudflare.md) · **Português (Brasil)**

> Plano 0.1.0, para o mantenedor aprovar. Decisão: [S-0052](adr/S-0052-edge-ban.pt-BR.md) (proposta). As etapas 1 e 2 estão implementadas em [edge-ban.pt-BR.md](edge-ban.pt-BR.md); as outras são plano e ganham regras, ameaças e testes próprios quando forem feitas.

## 1. O que é

Uma área da console, **Integrações › Cloudflare**, com seis etapas que o operador liga uma a uma. Cada etapa diz o que faz, a permissão de token que precisa, o plano da Cloudflare que exige, o que a console prepara, o comando que o admin roda no servidor e como se prova que funcionou.

Valem para todas as etapas as regras que já valem para a console (a console confere e gera, o admin aplica):

- A console nunca guarda nem vê um token da Cloudflare, nunca chama a API da Cloudflare e nunca grava na borda.
- Ela prepara um arquivo de configuração (`/etc/possessio/cloudflare.env`, chaves conhecidas, nada executado) e mostra o comando `sudo …/cloudflare.sh apply <etapa>`. O script do servidor mostra a diferença, pede confirmação, guarda o estado anterior e sabe desfazer (`cloudflare.sh undo <etapa>`).
- Um token por etapa, com o menor escopo possível, cada um num arquivo root 0600 em `/etc/possessio/secrets/`. Um token roubado de uma etapa não mexe nas outras.
- O estado de cada etapa (ligada, desligada, com erro, última conferência) é escrito pelo servidor num arquivo de status que a console lê só para leitura. Assim a console mostra a verdade da Cloudflare sem ter credencial.
- Tudo o que a integração cria na Cloudflare leva a marca `possessio:` na descrição ou nota, e ela só apaga o que tem essa marca.
- Nenhuma mudança de DNS. Proxy ligado ou desligado em cada nome é decisão do admin no painel da Cloudflare. A única exceção é o registro do subdomínio isca, com token próprio e marca `possessio:trap` ([edge-trap.pt-BR.md](edge-trap.pt-BR.md), S-0066).

## 2. As etapas

| Etapa | O que resolve | Permissão do token | No plano Pro | Estado |
| --- | --- | --- | --- | --- |
| 1. IP real e origem fechada | A borda e o nginx enxergam o IP do atacante e só aceitam a Cloudflare | nenhuma | sim | feita (lista oficial atualizada todo dia; prova na etapa 3) |
| 2. Bloqueio sincronizado | Quem o WAF recusa várias vezes é bloqueado na Cloudflare e desbloqueado junto com o fail2ban | Zone · Firewall Services · Read e Edit; e também Zone · Zone WAF · Read e Edit quando o ban vale só para os nomes (edge-ban BK-BAN33) | sim | feita |
| 3. Prova de que é a Cloudflare (Authenticated Origin Pulls) | Fecha a origem também para outros clientes da Cloudflare | Zone · SSL and Certificates · Edit | sim | feita |
| 4. Regras na borda da Cloudflare | Patches virtuais, limites de taxa e lista de bloqueados aplicados antes de chegar à origem | Zone · WAF · Edit, Account · Account Filter Lists · Edit | sim, com limites (abaixo) | plano |
| 5. Eventos da Cloudflare na telemetria | O que a Cloudflare bloqueou entra na linha do tempo do aparelho | Zone · Analytics · Read | sim, pela API GraphQL (Logpush é Enterprise) | plano |
| 6. Certificado do aparelho passando pela Cloudflare (mTLS) | Rotas com mTLS do aparelho funcionam com proxy ligado | Zone · SSL and Certificates · Edit, Zone · Transform Rules · Edit | **não**: CA própria só no Enterprise; no Pro, nome sem proxy | plano |

**Prioridade no plano Pro** (pedido do mantenedor): as etapas 1 a 5 funcionam no Pro e vêm primeiro. Só a 6 exige Enterprise; no Pro ela vira a recomendação de um nome sem proxy para as rotas mTLS. O que só existe em planos maiores fica marcado em cada etapa e a console só oferece o que o plano da zona tem (o servidor lê o plano da zona no `status`).

### Etapa 1. IP real e origem fechada (feita)

A Cloudflare é opcional e fica na frente da borda para CDN, DDoS e um primeiro WAF. A tela **Proteção na frente (CDN)** da console (`BK-CO30`) liga: ela é genérica por fornecedor (nenhum, Cloudflare, outros proxies), com a Cloudflare primeiro, e uma escolha só ajusta a borda, o cabeçalho aceito como endereço do cliente, a lista de nunca bloquear e o realip do nginx ([edge-ban.pt-BR.md](edge-ban.pt-BR.md) `BK-BAN23..BAN27`).


- Feito: `POSSESSIO_EDGE_CLIENT_IP=cloudflare` faz a borda aceitar conexão só das faixas da Cloudflare e ler o cliente do X-Forwarded-For com um salto confiável; o ban.sh gera o `realip.conf` do nginx (`CF-Connecting-IP` só de faixas da Cloudflare).
- Feito: a lista oficial (`ips-v4`, `ips-v6`) é mantida em dia no servidor todo dia pelo `provider.sh`, conferida antes do uso (só HTTPS, sem faixa privada ou larga, encolhimento grande retido) e, quando muda, a borda, o fail2ban e o nginx são gerados de novo. A console mostra a situação da lista e avisa quando ela está velha.
- As faixas da Cloudflare são compartilhadas por todos os clientes dela. Qualquer pessoa com uma conta pode apontar um nome dela para o IP da origem e passar pela lista. A etapa 3 fecha isso.
- Console: aviso quando a borda está em `cloudflare` e a etapa 3 está desligada.

### Etapa 2. Bloqueio sincronizado (feita)

[edge-ban.pt-BR.md](edge-ban.pt-BR.md). A tela "Bloqueio de atacantes" vira esta etapa da área Cloudflare.

### Etapa 3. Prova de que é a Cloudflare (feita)

Implementada em [edge-ban.pt-BR.md](edge-ban.pt-BR.md) (regras de BK-BAN17 a BK-BAN22): `cloudflare.sh origin-proof apply`, `POSSESSIO_EDGE_ORIGIN_PROOF=log|require` no apps.env e a escolha na tela Bloqueio de atacantes. O desenho abaixo é o que foi feito, com uma diferença: nenhuma chave fica no servidor (cada certificado vem com uma CA nova, e a borda confia na CA, não na folha).

- O que faz: liga Authenticated Origin Pulls por nome. O servidor gera um par de chaves e um certificado de cliente para a Cloudflare usar ao falar com a origem, sobe o certificado e a chave na Cloudflare (`/zones/{zona}/origin_tls_client_auth/hostnames/certificates`) e liga cada nome. A borda do Possessio passa a exigir esse certificado nas conexões que vêm da Cloudflare (o mesmo `filter_chain_match` da etapa 1, agora com validação do certificado de cliente da Cloudflare). O nginx ganha `ssl_verify_client on` com a mesma CA.
- Por que por nome e com certificado nosso: o certificado global da Cloudflare é o mesmo para todos os clientes dela e não prova nada.
- Ordem segura: primeiro a borda aceita com e sem certificado (só registra), a console mostra quantas conexões chegaram sem; depois o admin liga a exigência.
- Prova: uma conexão de uma faixa da Cloudflare sem o certificado é recusada antes do HTTP.
- Risco: a chave privada vai para a Cloudflare (ela precisa dela). Troca anual pelo próprio script, com dois certificados ativos durante a troca.

### Etapa 4. Regras na borda da Cloudflare

- Patches virtuais: os candidatos que o guard e o cofre do engano já exportam viram regras personalizadas da Cloudflare. No Pro: até 20 regras, sem expressão regular e sem a ação de só registrar (`log` é só Enterprise). Por isso cada regra nova entra primeiro como `managed_challenge` por até 72 horas, e só depois vira `block`; regra que precisa de regex fica no WAF local.
- Limites de taxa: no Pro são 2 regras, contadas por IP, janela de até 1 minuto, bloqueio de até 1 hora, filtrando por host e caminho. A console escolhe as duas rotas mais sensíveis do DoS L7 (entrada e emissão de token, por padrão), com folga sobre os limites locais (a Cloudflare corta o grosso, a borda corta o resto). Business sobe para 5 regras e 10 minutos.
- Lista de bloqueados: no Pro há 10 listas de IP e 10 mil itens na conta. Quando os bloqueios da etapa 2 passarem de algumas centenas, eles podem ir para uma lista `possessio_bans` com uma única regra, em vez de uma regra por endereço.
- Regras gerenciadas da Cloudflare (Pro em diante): a console só mostra se estão ligadas, porque ligar ou não é decisão do admin no painel.
- Tudo num conjunto de regras com nome `possessio`, versionado; `apply` substitui o conjunto inteiro, `undo` volta a versão anterior.
- Prova: cada regra gerada tem um pedido de teste que ela bloqueia e um pedido legítimo que ela deixa passar.

### Etapa 5. Eventos da Cloudflare na telemetria

- O servidor busca a cada poucos minutos os eventos de segurança da zona pela API GraphQL de análises (só leitura) e os grava, pseudonimizados como o resto, no formato que a telemetria já lê. No Pro a API guarda até 31 dias de eventos e consultas de até 30 dias; a busca a cada poucos minutos fica bem dentro disso. Em Enterprise, Logpush para um endpoint do coletor substitui a busca.
- O que entra: ação da Cloudflare, regra, rota, país e ASN, IP pseudonimizado. Nada de corpo.
- Uso: a história do aparelho mostra "bloqueado na Cloudflare". A pontuação de robô da Cloudflare só existe com Bot Management (Enterprise); quando houver, entra na pontuação de risco (cabeçalho só aceito em conexão provada pela etapa 3).
- Prova: um bloqueio de teste aparece na tela da história com a mesma hora e o mesmo IP pseudonimizado.

### Etapa 6. Certificado do aparelho passando pela Cloudflare

Hoje, com proxy ligado, a Cloudflare termina o TLS e o certificado do aparelho não chega à borda: rotas mTLS só funcionam com o nome sem proxy. Dois caminhos:

- **Enterprise (CA própria, até 5 por conta):** o servidor sobe a CA intermediária dos aparelhos (`mtls_certificates`), associa os nomes (`certificate_authorities/hostname_associations`) e cria duas regras de transformação, nesta ordem: apagar sempre `Client-Cert` e `Client-Cert-Chain` que vêm do cliente; depois, se `cf.tls_client_auth.cert_verified and not cf.tls_client_auth.cert_revoked`, preencher `Client-Cert` (RFC 9440) com o certificado. A borda só aceita `Client-Cert` em conexão já provada pela etapa 3; o gate confere a cadeia de novo com a própria CA e prende o token ao certificado como já faz.
- **Pro e Business:** a console recomenda um nome separado só para as rotas mTLS, sem proxy (nuvem cinza), e mostra o aviso de que esse nome não tem o WAF nem o bloqueio da Cloudflare (a etapa 2 continua valendo localmente).
- Exige: etapa 3 ligada e plano Enterprise. Sem ela, qualquer cliente da Cloudflare poderia mandar um `Client-Cert` forjado.
- Prova: aparelho com certificado bom passa; certificado de outra CA, revogado ou cabeçalho `Client-Cert` mandado pelo cliente são recusados.

## 3. Ordem recomendada

1 e 2 (feitas) → 3 (fecha o buraco mais sério e é pré-requisito da 6) → 5 (só lê, sem risco) → 4 (mexe em regras que valem para todos os nomes da zona) → 6 (só com Enterprise; no Pro, nome sem proxy para as rotas mTLS).

## 4. Fora deste plano

- Cloudflare Tunnel (origem sem porta aberta): bom, mas troca o desenho da borda; fica como alternativa à etapa 3 se o mantenedor quiser.
- Cloudflare Access (Zero Trust) e Turnstile: o desafio anti-robô e a posse do aparelho já são do Possessio.
- Mudar DNS ou o modo de proxy de um nome.

## 5. Ameaças a tratar quando as etapas forem feitas

- Cabeçalhos que a Cloudflare escreve (`Client-Cert`, pontuação de robô, IP) forjados por quem chega por outro caminho: só aceitos em conexão provada pela etapa 3.
- Token de uma etapa usado para desligar outra: um token por etapa, escopo mínimo.
- Regra da etapa 4 que bloqueia a zona inteira por engano: `managed_challenge` antes (abaixo do Enterprise não há ação de só registrar), conjunto versionado, `undo`.
- Chave da etapa 3 vazada pela Cloudflare: troca anual, revogação no script.

Etapa 3: ST-613 a ST-617 em [edge-ban.pt-BR.md §5](edge-ban.pt-BR.md#5-ameaças). Lista da etapa 1: ST-618 e ST-619 na mesma seção.
