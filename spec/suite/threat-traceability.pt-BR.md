# Rastreabilidade das ameaças da suíte de adoção

[English](threat-traceability.md) · **Português (Brasil)**

> Gerado por `bun tools/threats/traceability.ts` a partir das tabelas de ameaças em `spec/`, dos casos da bateria ofensiva (`go/battery`, `go/sensor/battery`) e das citações de `ST-NN` e `BK-*` nos testes, nos scripts de conferência e no modelo formal. Não editar à mão: rode o comando de novo depois de mexer em ameaças, regras ou testes (`--check` diz se está em dia).

A tabela é uma busca por identificadores. **Atacada pela bateria**: um caso da bateria cita a ameaça. **Citada por testes**: algum teste cita a ameaça. **Testes das regras dela**: algum teste cita ao menos uma das regras que a mitigam. **Só no modelo formal**: só o Lean a cita. **Sem teste automatizado**: nada a cita; é lacuna de cobertura, não falha conhecida. Um teste que cita uma ameaça mostra que alguém escreveu um teste com ela em mente, não que o teste basta. Parte das ameaças foi escrita depois do caso de bateria que as cita.

**905 ameaças** definidas em tabela, 409 delas com nota de risco antes da mitigação.

| | atacada pela bateria | citada por testes | testes das regras dela | só no modelo formal | sem teste automatizado |
|---|---|---|---|---|---|
| Todas | 69 | 431 | 252 | 4 | 149 |
| Com nota de risco | 61 | 159 | 144 | 4 | 41 |

| ST | Ameaça | Risco | Regras | Bateria | Testes que citam | Regras com teste | Lean | Estado |
|---|---|---|---|---|---|---|---|---|
| ST-01 | Atacante alcança o backend legado diretamente, sem passar pelo gate, com um bearer token roubado | Critical | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-02 | O cliente envia seu próprio `Possessio-Context` ou `X-Possessio-User` e o backend confia neles | Critical | 3 | BAT-ADP-02, BAT-ADP-08 | — | 3/3 | ✓ | atacada pela bateria |
| ST-03 | Uma context assertion capturada é reenviada ao backend em outra requisição | Medium | 1 | — | — | 1/1 | ✓ | testes das regras dela |
| ST-04 | A chave de assinatura da assertion vaza e qualquer pessoa interna pode emitir identidades | High | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-05 | O adapter falha aberto em timeout ou erro do gate (`failure_mode_allow`, políticas padrão de gateways) | Critical | 3 | — | — | 1/3 | ✓ | testes das regras dela |
| ST-06 | Algo diferente do edge chama o gate com um XFCC forjado | High | 2 | — | — | 2/2 | ✓ | testes das regras dela |
| ST-07 | Sobrecarga do gate ou do Redis derruba todas as rotas protegidas | Medium | 2 | — | — | 2/2 | ✓ | testes das regras dela |
| ST-08 | Caminhos normalizados de forma diferente pelo proxy e pelo gate (confusão de `htu` ou de política de rota: `%2F`, `..`, ponto final) | High | 3 | — | 1 | 2/3 | — | citada por testes |
| ST-09 | Cache de replay envenenado ou `jti` registrado antes das verificações, bloqueando proofs legítimos | Medium | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-10 | Downgrade para `monitor`: uma rota fica em `monitor` (ou volta a ele durante um incidente) e permanece aberta indefinidamente | Critical | 2 | — | — | 2/2 | ✓ | testes das regras dela |
| ST-11 | O atacante força o modo mais fraco com um header, cookie ou claim | High | 1 | — | — | 1/1 | ✓ | testes das regras dela |
| ST-12 | Plano de controle ou serviço de flags comprometido; modos trocados para `off` em silêncio | High | 1 | — | — | 1/1 | ✓ | testes das regras dela |
| ST-13 | Passkey sincronizada: a conta de nuvem do usuário é tomada e a passkey é usada no dispositivo do atacante | High | 4 | — | — | 3/4 | ✓ | testes das regras dela |
| ST-14 | Uma sessão roubada registra a passkey do atacante como persistência | High | 2 | BAT-POS-05, BAT-POS-06, BAT-POS-07 | 1 | 1/2 | ✓ | atacada pela bateria |
| ST-15 | Step-up assertion reutilizada para outra operação, ou usuário induzido a confirmar uma operação diferente (a tela da passkey não a mostra) | High | 2 | BAT-POS-01, BAT-POS-02, BAT-POS-03, BAT-POS-04 | — | 1/2 | — | atacada pela bateria |
| ST-16 | Cookie de sessão roubado na janela entre o login e o registro do DBSC, ou de um navegador que nunca registra | High | 3 | BAT-POS-08, BAT-POS-09, BAT-POS-10 | 1 | 0/3 | ✓ | atacada pela bateria |
| ST-17 | Em `monitor`, um atacante se comporta como um navegador sem suporte (nunca registra o DBSC) para manter uma sessão não vinculada e roubável | Medium | 3 | — | — | 2/3 | ✓ | testes das regras dela |
| ST-18 | Malware no computador do usuário usa a chave do DBSC no próprio local (o DBSC vincula ao dispositivo, não à pessoa) | High | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-19 | Navegador sem TPM mantém a chave do DBSC em software; a chave pode ser extraída por um stealer | Medium | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-20 | Bug em `possessio-keycloak` executa com os privilégios do IdP | High | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-21 | Um adapter de gateway comercial diverge da biblioteca (valida de forma diferente, falha aberto) | High | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-22 | A atualização do gateway ou do IdP muda o tratamento de headers ou a API de plugins e quebra ou abre o enforcement | High | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-23 | O IdP lê o certificado do cliente de um header bruto injetado por um cliente que o alcançou por outro caminho | Critical | 4 | — | — | 2/4 | — | testes das regras dela |
| ST-24 | O draft do DBSC muda nomes no wire; os navegadores deixam de registrar após uma atualização | Medium | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-25 | Registry alterado por um componente diferente do enrollment (novo `jkt` vinculado ao dispositivo de uma vítima) | High | 2 | BAT-ENR-17 | — | 2/2 | ✓ | atacada pela bateria |
| ST-26 | A chave de assinatura da CRL ou a credencial do provisioner é usada indevidamente para emitir ou revogar certificados | High | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-27 | Material de laboratório gerado por `init` vai parar em produção | Medium | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-28 | `doctor --probe` é apontado para hosts de terceiros ou usado como ferramenta de ataque | Low | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-29 | Um intermediário, a chave de assertion ou o certificado do edge expira sem aviso | Critical | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-30 | Balanceador L4 sem PROXY protocol: o IP do cliente é o do balanceador e os rate limits por IP ficam cegos | Medium | 1 | — | 1 | 0/1 | — | citada por testes |
| ST-31 | O balanceador L7 termina o mTLS, mas o proxy também confia em XFCC de qualquer outra origem que consiga alcançá-lo | Critical | 2 | — | 1 | 1/2 | ✓ | citada por testes |
| ST-32 | `htu` montado a partir do host ou da porta internos atrás do balanceador: os proofs falham, ou a verificação é relaxada para passarem | Medium | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-33 | Replay entre instâncias porque cada uma mantém seu próprio cache de `jti` | High | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-34 | O caminho de health check passa pelo gate ou alcança o backend sem identidade | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-35 | Desvio de relógio entre instâncias rejeita proofs válidos ou amplia janelas | Medium | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-36 | Uma CA emite certificados de dispositivo e de hop: um certificado de hop roubado autentica como dispositivo, ou um certificado de dispositivo é ace… | High | 1 | BAT-PKI-05 | — | 1/1 | — | atacada pela bateria |
| ST-37 | Uma chave privada de CA ou de dispositivo é copiada para o edge, o gate ou um ticket de suporte "para fazer a inspeção de TLS funcionar" | High | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-38 | CDN de terceiros na frente: a origem confia em um header de certificado porque a requisição veio das faixas de IP da CDN, que qualquer outro client… | Critical | 1 | — | 1 | 0/1 | — | citada por testes |
| ST-39 | O wizard é respondido de forma errada (balanceador declarado L4, mas que termina TLS; CDN não declarada) e a integração gerada confia no hop errado | Medium | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-40 | Uma tag de imagem móvel é redirecionada (registry ou publicador comprometido) e o gate ou a CA executa código do atacante com acesso às chaves de a… | Critical | 4 | — | — | 4/4 | — | testes das regras dela |
| ST-41 | Exploit no gate, no Keycloak ou na CA escapa do contêiner ou persiste dentro dele | High | 3 | — | — | 2/3 | — | testes das regras dela |
| ST-42 | A comprometimento de um serviço tier-0 passa despercebido (shell, conexão de saída inesperada, escritas fora dos volumes) | High | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-43 | Um agente privilegiado de shielding em runtime (eBPF) é ele próprio comprometido ou carrega um shield não assinado, ganhando controle em nível de k… | High | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-44 | O canal de release ou um mirror é comprometido, ou uma versão antiga vulnerável é servida como atual (rollback ou freeze) | High | 3 | — | — | 2/3 | — | testes das regras dela |
| ST-45 | O "latest" é puxado direto para produção e uma release quebrada ou maliciosa derruba o gate ou o abre | High | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-46 | Segredos vazam por variáveis de ambiente, camadas de imagem, arquivos Compose ou Git | High | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-47 | Hops internos sem mTLS ou com network policy aberta permitem que um vizinho comprometido fale com o Redis, o registry ou o gate | High | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-48 | Um bundle do plano de controle forjado, reenviado ou expirado é aceito pelos gates | High | 2 | BAT-SYNC-01, BAT-SYNC-02, BAT-SYNC-03 (+18) | — | 2/2 | ✓ | atacada pela bateria |
| ST-49 | O plano de controle (comprometido ou com erro) afrouxa a política em muitos gates ao mesmo tempo | Critical | 1 | BAT-SYNC-17, BAT-SYNC-18, BAT-SYNC-24 (+2) | — | 1/1 | ✓ | atacada pela bateria |
| ST-50 | Plano de controle indisponível; os gates operam com CRL e registry desatualizados | Medium | 1 | BAT-SYNC-30, BAT-SYNC-31, BAT-SYNC-32 | — | 1/1 | ✓ | atacada pela bateria |
| ST-51 | Canary envenenado: o candidato se comporta bem em 1 a 5 % (ou apenas para tráfego sintético) e se torna malicioso ou quebrado em 100 % | High | 4 | — | — | 4/4 | — | testes das regras dela |
| ST-52 | Gate de métricas manipulado: o candidato ou um atacante fornece métricas saudáveis para que uma release ruim seja promovida | High | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-53 | Downgrade por rollback: um atacante dispara o rollback para uma versão antiga com vulnerabilidade conhecida | High | 2 | — | — | 1/2 | ✓ | testes das regras dela |
| ST-54 | Migração incompatível de estado compartilhado: N quebra N-1 (ou o inverso) e o rollback corrompe o registry ou o cache de replay | High | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-55 | O orquestrador de atualização é comprometido e implanta imagens arbitrárias em todos os nós | High | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-56 | Deception usado como DoS contra nós: atacantes abrem muitas sessões para esgotar conexões mantidas, CPU ou orçamento de LLM | High | 2 | — | — | 0/2 | ✓ | só no modelo formal |
| ST-57 | Fuga da zona de deception para a produção, ou dados ou credenciais reais acessíveis a partir dela | High | 1 | — | — | 1/1 | ✓ | testes das regras dela |
| ST-58 | O falso é identificado como honeypot, e o atacante aprende quais sinais o desviam | Medium | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-59 | Falso positivo: um cliente ou parceiro legítimo é desviado e vê dados falsos | High | 4 | — | — | 0/4 | ✓ | só no modelo formal |
| ST-60 | O custo de geração do LLM cresce mais rápido que o do atacante (inversão de custo) | Medium | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-61 | O conteúdo de deception cruza para hack back (instruções que fazem o agente do atacante agir sobre os sistemas dele), criando responsabilidade legal | High | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-62 | Dados sintéticos coincidem acidentalmente com uma pessoa ou conta real, ou são derivados de valores de produção | Medium | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-63 | Envenenamento do aprendizado: um adversário autenticado molda o tráfego para que a proposta aceite seus payloads ou bloqueie um valor legítimo raro | High | 9 | — | — | 9/9 | ✓ | testes das regras dela |
| ST-64 | Divergência de parser: o guard e o backend leem os mesmos bytes de forma diferente (chaves duplicadas, codificações, CL+TE, downgrade de HTTP/2) e … | Critical | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-65 | Falso positivo: um contrato estrito ou um patch bloqueia clientes legítimos, num fluxo raro ou logo depois de uma release | Critical | 8 | — | — | 8/8 | ✓ | testes das regras dela |
| ST-66 | Patch malicioso ou induzido na IA: prompt injection num achado, log ou trecho de código conduz o assistente de redação, ou alguém de dentro assina … | High | 4 | — | — | 4/4 | ✓ | testes das regras dela |
| ST-67 | Dívida de segurança: patches virtuais viram a correção permanente e a causa raiz nunca é corrigida | High | 3 | — | — | 3/3 | ✓ | testes das regras dela |
| ST-68 | Guard como alvo de DoS: regex catastrófica, aninhamento profundo, arrays enormes, corpos grandes, CEL caro | High | 4 | — | — | 4/4 | ✓ | testes das regras dela |
| ST-69 | Falsificação de release: um cliente ou um backend comprometido manda um header dizendo ser uma release com contrato mais frouxo | Medium | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-70 | Descompasso no rolling deployment: o contrato de N recusa tráfego de N-1 ou o contrário | Medium | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-71 | Replay de token de fluxo, reúso para outro objeto ou pulo de etapa | Medium | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-72 | Capabilities de objeto lidas como autorização, e o IDOR/BOLA continua no backend | High | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-73 | Dados pessoais ou segredos vazam pelos logs do guard, pelas amostras de aprendizado ou pelo corpus de regressão | High | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-74 | Rotas opacas (streaming, WebSocket, uploads grandes) ou adapters sem acesso ao corpo escapam dos contratos de corpo | Medium | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-75 | Fuga de extensão ou execução sem limite, só se o item de pesquisa R1 (WASM) for adotado | High | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-76 | O efeito colateral acontece antes da inspeção da resposta: checagem de resposta não desfaz uma escrita ou um vazamento já transmitido | Medium | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-77 | Root ou Administrador no host legado cega, para ou falsifica o sensor, e o comprometimento parece silêncio | High | 5 | — | — | 3/5 | — | testes das regras dela |
| ST-78 | O sensor degrada o servidor do cliente: CPU, E/S de disco, memória ou disco cheio pelo spool | Medium | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-79 | Um defeito no sensor vira ponto de apoio ou caminho de escalada no host | Medium | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-80 | Segredos ou dados pessoais saem do host em linhas de log ou código enviado | High | 4 | BAT-SEN-04, BAT-SEN-05, BAT-SEN-06 | — | 1/4 | ✓ | atacada pela bateria |
| ST-81 | Relatórios falsos de um sensor forjado ou de uma chave de sensor roubada | Medium | 5 | BAT-SEN-02, BAT-SEN-10 | — | 3/5 | — | atacada pela bateria |
| ST-82 | Envelopes repetidos, reordenados ou apagados em trânsito ou no spool | Medium | 3 | BAT-SEN-01, BAT-SEN-03, BAT-SEN-11 | — | 3/3 | — | atacada pela bateria |
| ST-83 | Uma atualização maliciosa ou um rollback para uma versão vulnerável do sensor | High | 3 | BAT-SEN-14, BAT-SEN-15, BAT-SEN-16, BAT-SEN-17 | — | 1/3 | — | atacada pela bateria |
| ST-84 | As camadas legadas rodam uma biblioteca padrão do Go congelada, com avisos sem correção | Medium | 3 | — | — | 1/3 | — | testes das regras dela |
| ST-85 | Um web shell de vida curta é plantado e removido entre duas varreduras | Medium | 3 | — | — | 1/3 | — | testes das regras dela |
| ST-86 | O código enviado ataca o coletor ou o rascunho por IA que lê seus achados (bugs de parser, entrada enorme, prompt injection) | Medium | 4 | BAT-SEN-07, BAT-SEN-08, BAT-SEN-09, BAT-SEN-10 | — | 4/4 | — | atacada pela bateria |
| ST-87 | Um intruso edita ou trunca logs no host antes que o sensor os envie | Medium | 2 | BAT-SEN-07 | — | 1/2 | — | atacada pela bateria |
| ST-88 | Falsa confiança: o mapa arquivo → rota ou uma varredura limpa é lido como prova e afrouxa um contrato ou desculpa um incidente | Medium | 3 | — | — | 1/3 | — | testes das regras dela |
| ST-89 | A análise no host (modo B) acrescenta código e carga num host sem correções: padrão lento, arquivo grande ou defeito no analisador | Medium | 4 | — | — | 4/4 | ✓ | testes das regras dela |
| ST-90 | Um atacante força a virada para A (carga, arquivos enormes, edição da configuração) para cegar a análise no host | Medium | 2 | — | — | 2/2 | ✓ | testes das regras dela |
| ST-91 | Um painel comprometido ou um conjunto de chaves de operador roubadas manda um bloqueio que corta a aplicação | High | 6 | BAT-FEN-01, BAT-FEN-02, BAT-FEN-03 (+2) | — | 6/6 | ✓ | atacada pela bateria |
| ST-92 | O `possessio-fence` roda como root num host sem correções, então um defeito nele é comprometimento de root | High | 3 | BAT-FEN-03, BAT-FEN-09, BAT-FEN-12, BAT-FEN-14 | — | 1/3 | ✓ | atacada pela bateria |
| ST-93 | Um comando antigo ou capturado é repetido para bloquear de novo ou para remover um bloqueio | Medium | 2 | BAT-FEN-01, BAT-FEN-04, BAT-FEN-05 | — | 2/2 | ✓ | atacada pela bateria |
| ST-94 | A regra tranca o próprio gate (endereço errado, NAT ou balanceador no meio) | High | 4 | BAT-FEN-06, BAT-FEN-07, BAT-FEN-08, BAT-FEN-11 | — | 4/4 | ✓ | atacada pela bateria |
| ST-95 | Bypass não detectado: conexões curtas entre amostras, processo local com root escondendo sockets | Medium | 4 | BAT-SEN-12, BAT-SEN-13 | — | 3/4 | — | atacada pela bateria |
| ST-96 | Alarmes falsos de bypass, vindos de monitores ou de endereço do gate mal declarado, levam a um bloqueio desnecessário | Medium | 2 | BAT-FEN-08 | — | 2/2 | ✓ | atacada pela bateria |
| ST-97 | Um reload do firewall, as ferramentas do cliente ou um root local removem ou contornam a regra | Medium | 2 | BAT-FEN-13 | — | 2/2 | ✓ | atacada pela bateria |
| ST-98 | Um bundle JS/Dart comprometido (atualização over-the-air, pacote malicioso) usa a camada como oráculo de assinatura para outra origem | High | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-99 | O app manda uma chamada protegida pela pilha do framework (`fetch`, `dio`, `Image`) e a requisição sai sem mTLS nem DPoP | Medium | 2 | — | — | 2/2 | ✓ | testes das regras dela |
| ST-100 | Tokens ou proofs vazam por ferramentas de depuração de JS/Dart (inspetor de rede, logs, relatórios de crash) | Medium | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-101 | Evidência de atestação é gerada para outra chave que não a da sessão e reaproveitada com uma chave roubada | Medium | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-102 | A camada cai em silêncio para uma chave JS/Dart ou para a pilha HTTP do framework quando falta o módulo nativo | Medium | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-103 | Alguém acrescenta código que exporta a chave para alimentar o `SecurityContext` do `dart:io` ou uma biblioteca TLS em JS, "para o mTLS funcionar" | Medium | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-104 | Web: script injetado na página (XSS, script de terceiro comprometido) usa a chave não exportável enquanto a página está aberta | High | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-105 | Web: malware copia o perfil do navegador, e com ele a chave WebCrypto, para outro computador | Medium | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-106 | Web: um navegador sem DBSC é usado para manter viva uma sessão de cookie roubada | Medium | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-107 | Em aparelho com root ou jailbreak, instrumentação (Frida e afins) intercepta a ponte para ler tokens ou disparar requisições | Medium | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-108 | Web: o navegador limpa o IndexedDB e o app cria em silêncio uma chave nova com os tokens antigos | Medium | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-109 | Um corpo de resposta grande copiado pela ponte esgota a memória em aparelho de entrada | Low | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-110 | Um `apply` numa porta que já tem regra do fence confirmada troca a regra por uma provisória; se ninguém confirma, ou se o backend falha na instalaç… | Medium | 3 | — | — | 3/3 | ✓ | testes das regras dela |
| ST-111 | Um `confirm` atrasado, depois da janela e antes do próximo ciclo do fence, mantém uma regra que deveria ter sido desfeita | Low | 1 | — | — | 1/1 | ✓ | testes das regras dela |
| ST-112 | Um patch virtual assinado em `enforce` não tem efeito porque o contrato da rota (ou o guard da aplicação) está em `off`; o achado parece mitigado e… | High | 3 | — | — | 3/3 | ✓ | testes das regras dela |
| ST-113 | O gate e a validação embarcada pela integração JVM decidem diferente, e um deles vai para produção sem os casos de contrato | High | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-114 | Depois que a rota volta a `monitor` (release nova, schema trocado, prontidão regrediu), sessões já desviadas continuam na zona de deception até `ma… | Medium | 4 | — | — | 0/4 | ✓ | só no modelo formal |
| ST-115 | Um caminho que o backend lê igual a uma rota sensível (`%61` por `a`, caixa diferente, barra final) chega ao gate como outra string e cai numa rota… | High | 2 | BAT-GATE-11, BAT-GATE-12 | 1 | 2/2 | ✓ | atacada pela bateria |
| ST-116 | Um token verificado sem `sub` numa rota `dpop+device` pula o vínculo ao aparelho, porque não há usuário a comparar, e a requisição passa com qualqu… | Medium | 2 | BAT-GATE-09, BAT-GATE-10 | 1 | 2/2 | ✓ | atacada pela bateria |
| ST-117 | Um patch de corpo em `enforce` é contornado deixando o corpo ilegível (cortado pela borda, codificação errada, profundidade) ou falhando uma checag… | High | 2 | BAT-ADP-09, BAT-GATE-01, BAT-GATE-02 (+6) | 3 | 2/2 | ✓ | atacada pela bateria |
| ST-118 | O atacante que já tem a senha (e muitas vezes o e-mail) matricula uma passkey antes da vítima e "lava" a conta | Critical | 7 | — | — | 7/7 | — | testes das regras dela |
| ST-119 | A rota de onboarding vira oráculo de credenciais válidas para credential stuffing | High | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-120 | Um proxy de phishing em tempo real repassa a senha e o código da vítima ao onboarding real e matricula a passkey do atacante | Critical | 4 | — | — | 4/4 | ✓ | testes das regras dela |
| ST-121 | O relay de e-mail ou suas credenciais são comprometidos: códigos lidos, ou phishing enviado do domínio legítimo | Medium | 3 | — | — | 2/3 | — | testes das regras dela |
| ST-122 | A caixa de e-mail da vítima usa a mesma senha vazada, então o atacante recebe o código | High | 4 | — | — | 4/4 | — | testes das regras dela |
| ST-123 | O atacante inunda a vítima de códigos ou provoca novos desafios e suspensões em ciclo | Medium | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-124 | Navegadores sem DBSC são recusados em `paranoia` e parte dos usuários fica de fora | High | 3 | — | — | 2/3 | — | testes das regras dela |
| ST-125 | A base de correlação vaza quem usa qual conta e de onde | Medium | 4 | — | — | 2/4 | — | testes das regras dela |
| ST-126 | Um cookie de sessão legado roubado depois do login é reaproveitado em outro navegador | Medium | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-127 | O login legado é alcançado sem o gate, pulando a passkey | High | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-128 | Um painel comprometido ou uma chave de operador desliga o `paranoia` durante o ataque | High | 3 | — | — | 2/3 | ✓ | testes das regras dela |
| ST-129 | Um insider ou uma chave roubada liga o `paranoia` para obrigar todos a refazer a matrícula | Medium | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-130 | O gate e a aplicação normalizam o identificador de login de jeitos diferentes (caixa, espaços, Unicode), e uma passkey alcança outra conta | Medium | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-131 | `many_to_many` ou um grupo compartilhado largo demais deixa uma passkey alcançar muitas contas | Medium | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-132 | Uma passkey sincronizada é usada a partir da conta de nuvem comprometida do usuário (iCloud, Google) | Medium | 3 | — | — | 1/3 | — | testes das regras dela |
| ST-133 | O suporte ou o revisor é enganado por engenharia social e libera uma recuperação ou uma aprovação | High | 3 | — | — | 2/3 | — | testes das regras dela |
| ST-134 | A conta já foi tomada antes da postura e o e-mail dela já foi trocado para o do atacante | High | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-135 | O gate detecta errado o sucesso do login legado (cookie emitido também na falha) e vincula ou recusa errado | Medium | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-136 | Um atacante autenticado manda cargas que o gate permite e o CRS aponta, para manter o WAF em `monitor` (taxa de falso positivo acima do teto) e ass… | Medium | 3 | BAT-WAF-20, BAT-WAF-21 | 1 | 3/3 | — | atacada pela bateria |
| ST-137 | Um atacante inunda o WAF com requisições bloqueáveis para que uma regra automática o rebaixe para `monitor`, e então ataca | Critical | 1 | BAT-WAF-18, BAT-WAF-19 | 1 | 1/1 | — | atacada pela bateria |
| ST-138 | O WAF e o backend leem um corpo ou parâmetro de jeitos diferentes (chaves duplicadas, charset, fronteiras de multipart, poluição de parâmetros) e u… | Medium | 2 | BAT-WAF-01, BAT-WAF-02, BAT-WAF-03 (+7) | — | 2/2 | — | atacada pela bateria |
| ST-139 | O log do WAF vaza valores da requisição (tokens, números de cartão, dados pessoais) pelo dado casado, por uma mensagem de regra que expande `MATCHE… | Medium | 2 | BAT-WAF-22, BAT-WAF-23 | — | 2/2 | — | atacada pela bateria |
| ST-140 | O `possessio-waf` fora do ar ou lento derruba as rotas protegidas (falha fechada), ou um operador põe `failure_mode_allow: true` para voltar o serv… | High | 2 | BAT-WAF-11, BAT-WAF-15, BAT-WAF-16, BAT-WAF-17 | — | 2/2 | — | atacada pela bateria |
| ST-141 | Um atacante esconde carga num cabeçalho fora do CRS (`DPoP`, `Authorization`) para chegar a um backend que o lê | Medium | 2 | BAT-WAF-12, BAT-WAF-13, BAT-WAF-14 | — | 2/2 | — | atacada pela bateria |
| ST-142 | Injeção de log: texto controlado pelo atacante (um caminho, um cabeçalho, o dado casado do Coraza, argumentos de processo) forja um registro ou que… | — | 0 | BAT-TEL-13, BAT-TEL-14, BAT-TEL-15 (+3) | 2 | 0/0 | — | atacada pela bateria |
| ST-143 | Flood: o atacante gera eventos (recusas, casamentos do WAF) para encher as filas, atrasar o gate ou expulsar eventos de auditoria | High | 4 | — | — | 1/4 | — | testes das regras dela |
| ST-144 | Um token, prova DPoP, cookie, chave ou corpo chega ao SIEM, onde muito mais gente lê do que no gate | Critical | 4 | BAT-TEL-19, BAT-TEL-20, BAT-TEL-21, BAT-TEL-22 | — | 2/4 | ✓ | atacada pela bateria |
| ST-145 | Um intruso ou alguém de dentro edita, apaga ou corta a trilha de auditoria local para esconder o que fez | High | 4 | BAT-TEL-01, BAT-TEL-02, BAT-TEL-03 (+9) | — | 2/4 | ✓ | atacada pela bateria |
| ST-146 | Rebaixamento: um destino passa para UDP ou TCP para que os eventos sejam lidos ou alterados no caminho | Medium | 3 | — | — | 2/3 | — | testes das regras dela |
| ST-147 | Um SIEM falso recebe os eventos (sequestro de DNS ou de rota, TLS sem verificação) | Medium | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-148 | Cegueira: destinos removidos, filtros elevados ou o exportador parado para que um ataque passe sem ser visto | High | 4 | — | — | 2/4 | ✓ | testes das regras dela |
| ST-149 | Pseudônimos revertidos: um hash sem chave de um espaço pequeno de identificadores é enumerado, ou a chave do tenant vaza | Medium | 1 | BAT-TEL-25, BAT-TEL-26 | — | 0/1 | — | atacada pela bateria |
| ST-150 | O engano é revelado ao atacante por efeitos colaterais da telemetria (um cabeçalho, um atraso, um erro) ou por logs que o atacante consegue ler | Medium | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-151 | O `validate` e o `test` do painel são usados como scanner de portas ou SSRF para a rede interna | Medium | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-152 | Uma linha forjada num log do Coraza, do Tetragon ou do coletor ataca o ingestor (linha enorme, aninhamento fundo, defeito de parser) | Medium | 1 | BAT-TEL-23, BAT-TEL-24 | 1 | 0/1 | — | atacada pela bateria |
| ST-153 | O spool em disco vaza eventos ou é editado enquanto o SIEM está fora | Low | 2 | — | — | 1/2 | ✓ | testes das regras dela |
| ST-154 | Um plano de controle ou uma credencial do painel comprometidos desviam a exportação do SIEM para um host do atacante, com uma assinatura | High | 5 | — | — | 3/5 | — | testes das regras dela |
| ST-155 | Um intruso apaga segmentos antigos da auditoria e acrescenta um registro `audit.retention` forjado, para a trilha parecer podada de forma legítima | Medium | 2 | BAT-TEL-08 | 1 | 1/2 | ✓ | atacada pela bateria |
| ST-160 | Um chamador que não é a borda manda o próprio `x-forwarded-client-cert` (ou o cabeçalho de certificado da borda) e o gate liga o pedido a um aparel… | High | 3 | BAT-ADP-01 | — | 1/3 | ✓ | atacada pela bateria |
| ST-161 | O adaptador decide: erro do gate, pânico, gate ausente ou plugin do gateway vira permissão, ou uma recusa vira 2xx | High | 3 | BAT-ADP-03, BAT-ADP-04, BAT-ADP-05 (+2) | — | 0/3 | — | atacada pela bateria |
| ST-162 | Com TLS nos listeners de decisão, um endereço (loopback, IP de pod) ou um certificado não verificado ou fora do mapa é tomado como a borda | Medium | 3 | BAT-ADP-10, BAT-ADP-12, BAT-ADP-13 (+2) | — | 2/3 | — | atacada pela bateria |
| ST-163 | Um plugin de gateway aplica a remoção de cabeçalhos do gate depois das escritas (ou não aplica), e o backend fica com um cabeçalho de identidade fo… | Medium | 3 | BAT-ADP-11 | — | 0/3 | — | atacada pela bateria |
| ST-170 | Alguém com escrita no diretório de estado do gate apaga o bundle gravado; o gate reinicia da configuração local (versão 0) e aceita um bundle antig… | Medium | 2 | BAT-SYNC-16 | — | 2/2 | ✓ | atacada pela bateria |
| ST-171 | Um control plane comprometido acrescenta a própria chave de IdP ao `jwks` ou a própria CA de aparelho e passa a emitir tokens ou certificados de ap… | High | 2 | BAT-SYNC-19, BAT-SYNC-20, BAT-SYNC-21 (+2) | — | 2/2 | ✓ | atacada pela bateria |
| ST-180 | Um salto do gate para o Redis ou o PostgreSQL roda em texto claro em produção: URL `redis://`, `sslmode` mais fraco, ou parâmetro repetido em que o… | High | 2 | BAT-HARD-01, BAT-HARD-02, BAT-HARD-03 (+3) | — | 2/2 | — | atacada pela bateria |
| ST-181 | A chave que assina a asserção fica num arquivo ou é gerada na subida em produção | High | 2 | BAT-HARD-07, BAT-HARD-08, BAT-HARD-09 | — | 2/2 | — | atacada pela bateria |
| ST-182 | Uma tag de imagem é movida ou uma imagem sem assinatura é implantada (registro ou CI comprometidos) | High | 4 | — | — | 4/4 | — | testes das regras dela |
| ST-183 | Um contêiner da suíte roda como root, com sistema de arquivos gravável, capabilities a mais ou por tag, e uma falha de código vira acesso ao host | Medium | 4 | — | — | 4/4 | — | testes das regras dela |
| ST-184 | O `ext_authz` ou o listener de decisão fica alcançável em texto claro fora do loopback, e qualquer carga na rede pergunta ao gate como se fosse a b… | Medium | 2 | BAT-HARD-10 | — | 2/2 | — | atacada pela bateria |
| ST-190 | Um aparelho iOS é matriculado antes de a App Attest poder vincular a chave mTLS, e um cliente que nunca atesta (emulador, app modificado) fica com … | High | 8 | BAT-ENR-12, BAT-ENR-13, BAT-ENR-14 (+3) | — | 8/8 | — | atacada pela bateria |
| ST-191 | Uma mudança na PKI monta outra CRL ou aceita outro certificado para a mesma entrada sem ninguém perceber | Medium | 3 | BAT-PKI-10, BAT-PKI-11, BAT-PKI-12 (+3) | — | 3/3 | ✓ | atacada pela bateria |
| ST-192 | Sem cgo não há PKCS#11 em processo, e a chave da intermediária ou do provisioner acaba num arquivo ao lado do serviço Go | High | 2 | BAT-PKI-20, BAT-PKI-21 | — | 2/2 | — | atacada pela bateria |
| ST-193 | Uma CRL mais velha da mesma intermediária (`cRLNumber` menor ou igual, menos séries revogadas) é assinada de novo ou republicada, e um aparelho rev… | Medium | 2 | BAT-PKI-19 | 3 | 2/2 | ✓ | atacada pela bateria |
| ST-200 | Um pacote é alterado num espelho ou em trânsito; o script de instalação dele roda como root | High | 2 | BAT-SEN-16 | — | 1/2 | — | atacada pela bateria |
| ST-201 | Um erro ou uma linha injetada num script de instalação roda como root em todo host | High | 2 | BAT-SEN-19 | — | 2/2 | — | atacada pela bateria |
| ST-202 | Um pacote da CPU ou camada errada é instalado (modern num kernel 2.6.32, armv7 num armv6) e o sensor cai ou se comporta mal | Medium | 3 | BAT-SEN-17, BAT-SEN-20 | — | 2/3 | — | atacada pela bateria |
| ST-203 | O empacotador próprio grava metadados que alguma versão de `rpm`, `dpkg` ou `apk` lê de outro jeito (modos, donos, arquivos de configuração), deixa… | Medium | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-204 | Remover o pacote do fence deixa uma regra sem nada que a desfaça | Medium | 2 | BAT-FEN-13, BAT-FEN-15 | — | 2/2 | ✓ | atacada pela bateria |
| ST-205 | Uma dependência de pacote do host (interpretador, biblioteca, ferramenta) traz para o sensor as falhas, versões e ausência desse pacote | Medium | 1 | BAT-SEN-18 | — | 1/1 | — | atacada pela bateria |
| ST-206 | Diferença de parser no JSON do sensor e do fence: duas chaves que só diferem por caixa ou dobra Unicode (`kind`/`Kind`, `allow`/`Allow`) passam pel… | High | 2 | BAT-FEN-09, BAT-SEN-09, BAT-SEN-10 | — | 1/2 | — | atacada pela bateria |
| ST-207 | Uma regra do fence sobrevive ao próprio escopo: a porta sai da configuração local e o `clear` (que o script de remoção do pacote também roda) ou um… | Medium | 3 | BAT-FEN-13, BAT-FEN-14 | — | 3/3 | ✓ | atacada pela bateria |
| ST-208 | Segredos em log de acesso escapam da redação quando o log é JSON (`"http_authorization":"Bearer …"`) ou o nome do parâmetro vem com percent-encodin… | Medium | 1 | BAT-SEN-05, BAT-SEN-06 | — | 1/1 | — | atacada pela bateria |
| ST-210 | Um objeto de atestação capturado numa sessão é reapresentado em outra, ou duas vezes | High | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-211 | Evidência gerada por outro app (outro time ou bundle id) é apresentada como nossa | Medium | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-212 | Um objeto App Attest do ambiente de desenvolvimento é aceito em produção | Medium | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-213 | Uma cadeia forjada terminando numa raiz feita em casa, ou uma raiz colocada dentro do `x5c`, passa na verificação | High | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-214 | CBOR ou DER montado esgota o parser ou é lido de forma diferente por dois parsers | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-215 | Uma Key Attestation de emulador ou só de software é aceita como hardware | High | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-216 | A chave de atestação vazada de um modelo de aparelho (revogada pelo Google) continua assinando cadeias com cara de válidas | Medium | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-220 | Um pedido montado explora um parser do gate antes de qualquer autenticação (JWS, DPoP, XFCC, `htu`, normalização do path): pânico, explosão de memó… | High | 8 | — | — | 8/8 | — | testes das regras dela |
| ST-221 | Um certificado de cliente malicioso passa pela borda (falha do BoringSSL, CA errada no trust store da borda ou cadeia que a borda aceita e não deve… | High | 3 | — | — | 3/3 | ✓ | testes das regras dela |
| ST-222 | Certificados enormes, cadeias longas ou muitos SANs e extensões esgotam CPU ou memória no handshake ou no gate | Medium | 4 | — | — | 4/4 | ✓ | testes das regras dela |
| ST-223 | Um algoritmo fraco é aceito em algum ponto da cadeia ou do handshake (RSA abaixo de 2048, SHA-1, MD5, P-224 ou outras curvas, Ed25519 fora da spec … | Medium | 2 | — | — | 2/2 | ✓ | testes das regras dela |
| ST-224 | Uma extensão crítica que um parser ignora e o outro aplica (ou o contrário) faz o BoringSSL e o Go discordarem sobre o mesmo certificado | Medium | 2 | — | — | 2/2 | ✓ | testes das regras dela |
| ST-225 | Execução remota de código no Envoy ou no `possessio-waf` (Coraza, expressões regulares do CRS, runtime do Go) escapa do contêiner | High | 6 | — | — | 6/6 | — | testes das regras dela |
| ST-226 | De um Envoy ou WAF comprometido o atacante passa para a CA (step-ca), KMS/Vault, PostgreSQL ou Redis | Critical | 5 | — | — | 5/5 | — | testes das regras dela |
| ST-227 | Uma CVE crítica no Envoy, BoringSSL, Coraza/CRS, Go ou no gate é pública e a produção ainda roda a versão vulnerável | Critical | 6 | — | — | 6/6 | ✓ | testes das regras dela |
| ST-228 | Um patch virtual forjado ou malicioso afrouxa o WAF (`allow`, `pass`, `ctl:ruleEngine=Off`, `SecRuleRemoveById`) ou lê arquivos e rede por um operador | High | 4 | — | — | 4/4 | ✓ | testes das regras dela |
| ST-229 | Um patch virtual antigo é reapresentado, um nunca vence, ou um ruim bloqueia tráfego legítimo em todo lugar de uma vez | Medium | 2 | — | — | 2/2 | ✓ | testes das regras dela |
| ST-230 | **Aprendizado envenenado.** Um atacante ativo durante a janela (web shell, bypass) põe o próprio comportamento, como `sh -c`, um endereço de saída … | Critical | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-231 | **Caminho raro não observado.** O fechamento mensal, o backup, a página de erro, a renovação de certificado ou o teste de recuperação de desastre r… | Critical | 9 | — | — | 0/9 | — | sem teste automatizado |
| ST-232 | A generalização ou um rascunho largo permite muito mais do que foi visto (`/var/www/**` gravável, toda chamada vista uma vez num deploy) e dá falsa… | High | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-233 | O `possessio-tracer` roda privilegiado: um bug no carregador eBPF, no ptrace, no verificador de comandos ou na leitura do `/proc` vira root no host | High | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-234 | O ptrace deixa lento ou para o worker rastreado; uma queda do tracer deixa o worker parado ou o mata | High | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-235 | Um programa eBPF ou um gancho pesado desestabiliza ou deixa lento um kernel antigo ou com backport (RHEL 8 4.18) | High | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-236 | A detecção de nível erra e um rascunho afirma evidência que seus níveis nunca tiveram (eBPF dado pela versão, regras de auditoria não instaladas) | Medium | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-237 | **Rebaixamento.** Um atacante ou um operador para o auditd, descarrega um perfil complain, mata o tracer ou põe o SELinux em permissive, cegando o … | High | 4 | — | — | 0/4 | — | sem teste automatizado |
| ST-238 | Regras de auditoria do aprendizado entopem o backlog do kernel ou o disco; com `-f 2`, um estouro dá panic no host | High | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-239 | Segredos saem do host nas observações: senhas em argumentos de processos filhos, dado pessoal em caminhos | High | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-240 | Um rascunho é alterado entre o coletor e o host, ou é carregado um perfil diferente do revisado | Medium | 4 | — | — | 0/4 | — | sem teste automatizado |
| ST-241 | A aplicação muda depois do aprendizado (release nova, biblioteca nova) e um perfil em enforce bloqueia o comportamento novo | High | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-242 | Rascunhos ficam para sempre em monitor, e a console mostra um hardening que não existe | Medium | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-243 | O enforce de saída quebra uma dependência cujos endereços mudam (CDN, API de nuvem, DNS) | Medium | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-244 | **O aprendizado enfraquece o que está em vigor:** um sujeito confinado é posto em permissive ou complain para aprender, ou o sistema inteiro vai pa… | High | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-245 | Um módulo SELinux no estilo audit2allow concede permissões perigosas (leitura de `shadow_t`, `execmem`, booleans) porque foram vistas | High | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-246 | Um nível baixo perde processos e conexões de vida curta, e o perfil parece completo | High | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-247 | Um rascunho seccomp da arquitetura ou ABI errada bloqueia chamadas normais ou deixa um caminho aberto (x32, `socketcall` no i386) | Medium | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-248 | Uma enxurrada de eventos estoura os orçamentos, observações são descartadas e a janela parece limpa | Medium | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-249 | **Aperto antecipado abusado ou sem registro:** um root local usa `apply --early` para carregar um pacote editado, ou aperta sem ninguém saber | Medium | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-250 | Um comando forjado ou repetido da console, ou uma política do Tetragon com `Sigkill`, derruba a aplicação | Medium | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-251 | Os perfis descrevem a rede interna e os programas, e vazam do coletor ou da console | Medium | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-260 | Um erro no verificador WebAuthn próprio do projeto (`go/reonboard/webauthn`, escolhido no lugar de uma biblioteca externa em 2026-11-29) aceita um … | High | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-261 | As réplicas do gate não compartilham sessões de passkey, vínculos de cookie e estado do onboarding (em memória nesta versão): em outra réplica um c… | Medium | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-262 | O passo de credenciais demora mais que o atraso mínimo quando o diretório, o relay ou a aplicação estão lentos, e o tempo volta a separar credencia… | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-263 | A farm with GPUs or many machines solves proofs of work faster than the cost means anything | — | 3 | — | — | 2/3 | — | testes das regras dela |
| ST-264 | A pass or solution is copied to other clients | — | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-265 | The HMAC key leaks and an attacker mints passes | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-266 | The posture file is removed or corrupted to turn the challenge off | — | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-267 | External provider outage or slowness used to open the route or to tie up the gate | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-268 | Human solver farms or AI solvers pass Turnstile or reCAPTCHA tokens | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-269 | Personal data (IP, browser signals) goes to a third party abroad without a legal basis | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-270 | Legitimate users on weak devices, without JavaScript, or using assistive technology are locked out | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-271 | A forged `possessio-pass` or `possessio-pow` reaches the backend and is trusted there | — | 1 | — | — | 1/1 | ✓ | testes das regras dela |
| ST-272 | Replay cache down turns the challenge into a pass | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-273 | A client forges `possessio-tls-fingerprint` to look like a browser | — | 1 | — | — | 1/1 | ✓ | testes das regras dela |
| ST-274 | Bot tools copy a browser's TLS handshake (uTLS, curl-impersonate) | — | 4 | — | — | 0/4 | — | sem teste automatizado |
| ST-275 | A false positive (shared NAT, corporate proxy, a cloud-hosted legitimate client) gets challenged | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-276 | An attacker spreads requests across many fresh DPoP keys to avoid the rhythm signal | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-277 | Memory exhaustion through many subjects in the rhythm table | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-278 | Rhythm differs across gate instances behind a load balancer | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-279 | A bot sends a perfect browser score | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-280 | Behavioral telemetry becomes biometric personal data sent to the server | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-281 | People using a keyboard or assistive technology get worse browser scores | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-282 | A compromised or abandoned browser scoring library runs in the app's pages | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-290 | Uma inundação HTTP de muitos endereços (botnet), cada um abaixo do seu balde, satura o WAF, o gate ou o backend legado | High | 5 | BAT-DOS-01 | — | 3/5 | — | atacada pela bateria |
| ST-291 | Um cliente forja `X-Forwarded-For` para trocar de endereço e escapar do balde por endereço, ou para gastar o balde de um endereço vítima | Medium | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-292 | Um cliente manda `possessio-l7-cert` com o hash do certificado de outro aparelho para esgotar o balde desse aparelho | Low | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-293 | A chave DPoP de um cabeçalho de prova não verificado vira chave de balde, e qualquer um que viu a chave pública de um aparelho gasta o balde dele | Medium | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-294 | Muitos usuários legítimos atrás de um endereço (NAT de operadora, proxy corporativo) dividem um balde por endereço e são recusados, mais ainda em `… | Medium | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-295 | Clientes lentos (slowloris, corpo lento, keep-alive ocioso) e abuso de HTTP/2 (rapid reset, inundação de quadros de controle, janelas minúsculas) e… | Medium | 4 | BAT-DOS-02 | — | 3/4 | — | atacada pela bateria |
| ST-296 | Um atacante segura os poucos workers do backend legado com requisições lentas numa rota cara, e as requisições legítimas ficam na fila atrás | High | 2 | BAT-DOS-03 | — | 2/2 | — | atacada pela bateria |
| ST-297 | Alguém afrouxa os limites localmente: desliga a `paranoia`, escreve zero na chave dos filtros normais ou usa a API de runtime do admin, sem as duas… | Medium | 3 | — | — | 2/3 | — | testes das regras dela |
| ST-298 | Um atacante espalha endereços ou certificados distintos para despejar chaves da LRU dos baldes, e os baldes dele recomeçam cheios | Low | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-299 | Requisições esperando um backend lento mantêm abertos os streams de `ext_proc` com o WAF; com o cluster do WAF no breaker padrão do Envoy (1024) o … | High | 1 | BAT-DOS-04 | — | 1/1 | — | atacada pela bateria |
| ST-300 | Um teto recusa clientes legítimos (rotina rara, release que muda os tamanhos) | — | 5 | — | — | 0/5 | — | sem teste automatizado |
| ST-301 | Um atacante autenticado infla o histórico antes de atacar, para ganhar um teto alto | — | 4 | — | — | 0/4 | — | sem teste automatizado |
| ST-302 | Um atacante gasta um orçamento compartilhado para negar serviço aos outros | — | 4 | — | — | 0/4 | — | sem teste automatizado |
| ST-303 | Muitos sujeitos falsos ou roubados, cada um abaixo do teto por sujeito | — | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-304 | Exfiltração lenta abaixo de todos os tetos | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-305 | O armazenamento de contadores é derrubado para tirar os tetos | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-306 | O armazenamento ou o histórico vaza quem acessou o quê | — | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-307 | Um operador ou uma credencial roubada da console sobe um teto para ajudar um ataque | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-308 | Compactação ou envio em pedaços esconde o volume real da medida A | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-309 | O atacante leva o estrago para uma rota sem teto (nova, de fluxo contínuo, nunca vista) | — | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-310 | A inserção quebra uma página ou um formulário | — | 3 | — | — | 1/3 | — | testes das regras dela |
| ST-311 | O motor de inserção vira alvo de parser (HTML enorme ou malformado vindo de um backend comprometido) | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-312 | Um usuário ou ferramenta legítima dispara uma isca (preenchimento automático, tecnologia assistiva, rastreador, teste contratado) | — | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-313 | O atacante aprende a reconhecer as iscas e as evita | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-314 | Valores inseridos por sessão são servidos a outro usuário por um cache compartilhado | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-315 | Uma ficha é roubada ou repetida (um script injetado na página legada lê o campo oculto) | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-316 | Um atacante abre o formulário antes e então dispara o exploit com ficha válida | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-317 | A descoberta classifica errado um formulário e um recibo bloqueia uma ação normal, ou deixa passar uma de alto valor | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-318 | O livro de recibos vaza quem mudou o quê e quando | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-319 | O usuário é levado a assinar um recibo de uma operação que não entende | — | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-320 | Um cliente legítimo recebe confirmação, aperto ou desvio por causa do sinal de caminho | — | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-321 | Uma falha de mentira é mostrada a um cliente legítimo ou a um testador contratado | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-322 | Uma resposta falsa revela algo real, ou é incoerente e expõe o engano | — | 4 | — | — | 1/4 | — | testes das regras dela |
| ST-323 | O atoleiro é usado para esgotar o defensor (conexões, CPU, orçamento de modelo) | — | 3 | — | 1 | 1/3 | — | citada por testes |
| ST-324 | A métrica de custo é lida como garantia, ou manipulada pelo atacante | — | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-325 | A chave de API do atacante residente vaza | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-326 | O atacante residente é apontado para um terceiro ou para a produção | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-327 | A ferramenta ofensiva ou o agente dela é comprometido, ou manipulado por conteúdo do alvo (prompt injection), e age fora do escopo | — | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-328 | Uma lição da homologação gera uma regra que bloqueia tráfego legítimo de produção | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-329 | A homologação difere da produção: falsa confiança depois de uma rodada limpa | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-330 | Uma regra de saída corta algo vital (o banco, o provedor de identidade) e a aplicação para | — | 2 | BAT-CON-04 | 1 | 2/2 | — | atacada pela bateria |
| ST-331 | Um atacante já no servidor ensina o próprio destino durante o aprendizado | — | 3 | BAT-CON-01 | 1 | 2/3 | — | atacada pela bateria |
| ST-332 | Exfiltração por um destino permitido (relay de e-mail, resolvedor de DNS, o servidor do banco) | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-333 | Respostas de DNS são forjadas para pôr o endereço do atacante no conjunto de um nome permitido | — | 1 | BAT-CON-02 | 1 | 1/1 | — | atacada pela bateria |
| ST-334 | Um painel comprometido ou uma chave de operador roubada libera um destino ou descongela o servidor | — | 3 | BAT-CON-03 | 1 | 3/3 | ✓ | atacada pela bateria |
| ST-335 | A lista boa ou a cópia boa é envenenada: um arquivo malicioso entra como legítimo | — | 3 | BAT-CON-05 | — | 3/3 | — | atacada pela bateria |
| ST-336 | O `possessio-heal` é um processo root que escreve arquivos: um defeito nele, ou um comando forjado, planta ou destrói arquivos | — | 2 | BAT-CON-05 | 1 | 2/2 | — | atacada pela bateria |
| ST-337 | Um deploy legítimo durante o congelamento é desfeito e a aplicação quebra | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-338 | O atacante usa o congelamento para negar serviço: inunda a pasta web de arquivos para a cura consumir o servidor | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-339 | A cópia boa no coletor vaza o código-fonte da aplicação e segredos embutidos | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-340 | Um atacante autenticado ou um agente de IA enumera ids de registro e lê outras contas por uma checagem de autorização quebrada no backend | — | 3 | — | — | 1/3 | — | testes das regras dela |
| ST-341 | O atacante pede uma representação que muda o canário (compressão, exportação em base64, imagem, campo parcial) | — | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-342 | Respostas enormes ou em streaming para passar sem inspeção | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-343 | Um `x-possessio-user` ou cookie de sessão forjado faz a guarda achar que a resposta é da vítima | — | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-344 | Um canário errado (cadastrado para o dono errado, compartilhado mas listado para um só) bloqueia um usuário legítimo | — | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-345 | Os valores dos canários vazam por log ou telemetria e o atacante aprende a evitá-los | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-346 | Esgotamento de memória com muitas sessões ou portadores em quarentena | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-347 | O atacante espalha a enumeração por muitas contas ou aparelhos | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-348 | Uma conta privilegiada é tomada e usada para ler tudo | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-349 | Uma mudança no verificador passa a aceitar em silêncio uma prova que a norma proíbe (por exemplo `alg` simétrico, segundo cabeçalho DPoP, `ath` aus… | — | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-350 | O catálogo declara cobertura que nenhum teste fornece | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-351 | Um desvio aceito continua depois que o motivo sumiu | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-360 | O pacote ou o instalador é alterado no caminho e o operador roda o script do atacante como root | High | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-361 | O host não aplica os perfis (SELinux em permissive, Docker sem `selinux-enabled`, runtime rootless com AppArmor) e a pilha parece confinada | High | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-362 | A máquina da proteção roda com atualização de segurança pendente ou com kernel novo instalado e não carregado, e uma falha conhecida do kernel deix… | High | 4 | — | — | 4/4 | — | testes das regras dela |
| ST-363 | O runtime é alcançado por um `DOCKER_HOST` TCP, e qualquer um nessa rede vira root no host | High | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-364 | Em host SELinux a borda roda como `container_t` e uma execução de código no Envoy ou no WAF consegue abrir outros programas dentro do contêiner | Medium | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-365 | Políticas do Tetragon em enforce matam um serviço legítimo na primeira instalação | Medium | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-366 | Com `key-offline`, uma chave de laboratório roubada assina uma imagem maliciosa e nenhum log de transparência mostra | Medium | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-367 | O binário do cosign baixado pelo instalador é trocado | Medium | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-368 | Uma imagem de outra CPU roda sob emulação QEMU, com o emulador dentro da fronteira de confiança e um filtro seccomp da arquitetura errada | Low | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-369 | O hardening tranca o operador do lado de fora ou derruba o runtime (SSH sem chave, `daemon.json` inválido) | Medium | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-370 | Senha roubada ou adivinhada, ou página de login falsa, dá acesso à console | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-371 | Sensor invadido manda marcação ou script num caminho, indicador ou campo do batimento, executado no navegador do operador | — | 2 | — | 2 | 0/2 | — | citada por testes |
| ST-372 | Envelopes recusados pelo coletor enchem a console de servidores falsos ou escondem um verdadeiro | — | 1 | — | 2 | 0/1 | — | citada por testes |
| ST-373 | Quem vê a saída da partida, ou adivinha, se cadastra antes do operador | — | 2 | — | 1 | 0/2 | — | citada por testes |
| ST-374 | Página de outro site faz o navegador do operador agir na console (CSRF) | — | 2 | — | 1 | 0/2 | — | citada por testes |
| ST-375 | DNS rebinding deixa uma página remota ler a console no loopback | — | 1 | — | 1 | 0/1 | — | citada por testes |
| ST-376 | Autenticador clonado ou cerimônia repetida entra | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-377 | Cookie de sessão roubado continua valendo | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-378 | Quem controla a console forja uma ordem do fence ou uma mudança de política | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-379 | O arquivo do coletor fica ilegível, roda ou é truncado e a console mostra dado velho como atual | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-380 | Quem acessa o diretório de estado da console edita ou apaga linhas da auditoria para esconder uma entrada | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-381 | Uma conta de operador invadida remove os outros operadores para ficar com a console | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-382 | Um admin invadido liga "Estou sob ataque" e depois afrouxa proteções com uma assinatura | — | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-383 | Código vazado matricula um sensor do atacante | — | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-384 | Console tomada aprova um sensor do atacante | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-385 | Alguém troca o pedido pendente por outra chave antes da aprovação | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-386 | A chave da CA mínima vaza | — | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-387 | O endpoint de matrícula sem autenticação é usado para encher o diretório | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-388 | O TLS "verifica se houver" deixa um sensor sem certificado mandar envelopes | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-389 | Um intermediário responde ao comando de matrícula | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-390 | Envenenamento: durante o aprendizado, muitas origens fazem o atalho até ele virar normal. Medido: sem a exclusão, a detecção cai de 12 em 12 para 0 | — | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-391 | Imitação: o atacante pede o predecessor e depois ataca | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-392 | Plantar histórico: o predecessor conta como visto mesmo quando foi recusado ou redirecionado, porque o histórico é escrito antes de a resposta existir | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-393 | Origem compartilhada: atrás do mesmo NAT, o histórico de outros usuários cobre o atacante | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-394 | `Sec-Fetch-*` forjado para escolher a classe | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-395 | Pressão de memória: muitas sessões expulsam o histórico de usuários reais, que passam a gerar sinal | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-396 | O histórico é dado de comportamento de uma pessoa | — | 2 | — | — | 0/2 | — | sem teste automatizado |
| ST-397 | Modelo envelhecido depois de uma versão: caminhos novos parecem ataque | — | 3 | — | — | 0/3 | — | sem teste automatizado |
| ST-400 | O histórico vira um depósito de dados pessoais: corpos, valores de cabeçalho ou de query, tokens | High | 2 | — | 4 | 2/2 | ✓ | citada por testes |
| ST-401 | Pseudônimos revertidos por enumeração (endereços, ids de aparelho) | High | 2 | — | 1 | 2/2 | ✓ | citada por testes |
| ST-402 | Dado fica além de 24 horas (expurgo parado, segmento que nunca fecha) | Medium | 1 | — | 3 | 1/1 | ✓ | citada por testes |
| ST-403 | Alguém com acesso ao host altera, apaga ou reordena entradas para esconder um ataque | High | 3 | — | 1 | 3/3 | ✓ | citada por testes |
| ST-404 | Um pacote de evidência é forjado ou alterado depois do congelamento | Medium | 2 | — | 1 | 2/2 | ✓ | citada por testes |
| ST-405 | Um atacante dispara alertas em massa para lotar o disco de pacotes | Medium | 2 | — | 1 | 2/2 | ✓ | citada por testes |
| ST-406 | Um atacante espalha o ataque por aparelhos e endereços, ou espera, para o início da sessão sumir | Medium | 2 | — | — | 2/2 | ✓ | testes das regras dela |
| ST-407 | O histórico é lido sem autorização pelo endpoint ou pela console | Medium | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-408 | Uma linha de fonte forjada prende eventos a outro aparelho | Medium | 2 | — | 1 | 2/2 | ✓ | citada por testes |
| ST-409 | Tráfego alto esgota a memória ou o disco do histórico | Medium | 1 | — | 2 | 1/1 | ✓ | citada por testes |
| ST-410 | O conteúdo do cofre vaza (cargas do atacante podem levar dados roubados ou malware) | High | 2 | — | 2 | 2/2 | ✓ | citada por testes |
| ST-411 | Alguém de dentro lê o cofre sem necessidade | Medium | 2 | — | 2 | 2/2 | ✓ | citada por testes |
| ST-412 | Registros do cofre são alterados ou apagados | Medium | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-413 | Um atacante lota o cofre com corpos grandes | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-414 | Um candidato exportado quebra ou afrouxa a produção | Low | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-415 | Sessões do cofre ficam além da retenção | Low | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-416 | Uma chave de pseudônimo rotacionada ou vazada expõe entradas antigas ou as esconde das consultas | Medium | 1 | — | 2 | 1/1 | ✓ | citada por testes |
| ST-417 | Quem escreve em `requests/` forja congelamentos manuais | Low | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-418 | A credencial de um usuário real chega ao cofre (token roubado reusado pelo atacante, falso positivo desviado) e fica 90 dias | High | 1 | — | 2 | 1/1 | ✓ | citada por testes |
| ST-419 | A exportação imprime o pedido do atacante em texto claro e vaza uma credencial na query ou no corpo | Medium | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-420 | Um ID token forjado (alg none, HS256 com a chave pública, chave que o provedor não publicou) faz alguém entrar | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-421 | CSRF de login ou injeção de código: código ou state do atacante, concluído no navegador do operador, vincula ou faz entrar a identidade errada | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-422 | Token emitido para outro cliente ou por outro emissor (confusão de provedor) é aceito | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-423 | Quem toma a conta da empresa de uma pessoa entra na console sem a passkey | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-424 | ID token ou retorno velho ou repetido faz entrar de novo | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-425 | O código, o token ou o segredo vaza por Referer, log ou barra de endereço | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-426 | Uma descoberta hostil aponta a console para outro host ou para http puro | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-427 | Uma console invadida aponta uma aplicação para outro servidor interno, ou tira uma da proteção | — | 2 | — | 1 | 0/2 | — | citada por testes |
| ST-428 | O segredo do Turnstile ou do reCAPTCHA vaza pela console, pela trilha, por um arquivo baixado ou pelo navegador | — | 2 | — | 1 | 1/2 | — | citada por testes |
| ST-429 | Uma console invadida usa o assistente para trocar o desafio por um provedor que ela controla, ou para tirar a conferência do nome | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-460 | O atacante alimenta a zona de engano com requisições montadas para que um patch rascunhado a partir delas bloqueie clientes legítimos (o nosso patc… | Medium | 4 | — | — | 4/4 | ✓ | testes das regras dela |
| ST-461 | Toda interação na zona de engano vira regra de bloqueio, e uma sessão barulhenta faz o conjunto de regras crescer sem limite | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-462 | Credenciais ou dados pessoais de terceiros enviados pelo atacante (tokens roubados, dados reais de clientes) ficam guardados em achados, rascunhos … | High | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-463 | A fábrica é inundada: uma sessão desviada manda milhares de requisições para esgotar o tempo de revisão ou o custo de rascunho | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-464 | Uma requisição capturada é reenviada à produção por uma ferramenta ou por um operador e causa efeito irreversível (transferência, alteração cadastral) | High | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-470 | Root no servidor da proteção, ou leitura da memória do processo, copia uma chave em software sem deixar rastro e assina asserções, certificados de … | — | 4 | — | 1 | 3/4 | — | citada por testes |
| ST-471 | Backup, snapshot da VM ou disco descartado guarda o arquivo da chave e a senha juntos | — | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-472 | Um arquivo de chave é usado para outro uso (a chave do sync assina asserção) | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-473 | Arquivo de chave roubado é aberto adivinhando senha fraca fora de linha | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-474 | Chaves em software rodam sem ninguém ter aceitado, com aceite de um texto antigo, ou com o nome de outra pessoa | — | 5 | — | 3 | 5/5 | — | citada por testes |
| ST-475 | O operador "migra" importando a chave em software no HSM e acredita estar seguro | — | 3 | — | 2 | 3/3 | — | citada por testes |
| ST-476 | O destino guarda a chave em software do provedor ou exportável enquanto o operador acredita que está em HSM | — | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-477 | Credenciais de nuvem vazam por variável de ambiente ou linha de comando | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-478 | A rotação tranca clientes: verificadores recusam a chave nova, ou aparelhos com o certificado antigo são recusados | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-479 | Uma console comprometida aceita o risco sozinha ou esconde o banner | — | 3 | — | 1 | 3/3 | — | citada por testes |
| ST-480 | Um parâmetro do plano injeta comando de shell no arquivo gerado | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-481 | Um endpoint do KMS adulterado ou mal roteado devolve assinatura de outra chave ou versão | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-482 | A chave em software fica no disco depois da migração | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-490 | Cookie de sessão roubado usado de outro computador, sem assinatura | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-491 | Cookie roubado usado em outro navegador que instalou o próprio SW e chave | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-492 | Ladrão usa o cookie antes do primeiro pedido assinado da vítima (corrida no vínculo) | — | 1 | BAT-POS-09, BAT-POS-11 | 1 | 0/1 | ✓ | atacada pela bateria |
| ST-493 | Corpo trocado em trânsito depois da borda ou por extensão do navegador | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-494 | Pedido assinado capturado e repetido | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-495 | Assinatura válida reaproveitada em outro método, caminho ou origem | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-496 | Downgrade: atacante manda pedido sem assinatura ou finge ser aparelho nativo | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-497 | XSS na aplicação usa o SW para assinar pedidos enquanto a página está aberta | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-498 | Malware no computador lê a chave do IndexedDB | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-499 | Registro da chave pública de outra pessoa | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-500 | Inundação de registros ou desafios enche o armazenamento | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-501 | SW da aplicação se registra no lugar do nosso e para de assinar | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-502 | Marcador do script original usado para passar pedido sem assinatura | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-503 | Bilhete do WebSocket roubado | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-504 | Partida em laço ou navegador sem suporte trava o usuário | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-505 | Relógio do aparelho errado recusa todos os pedidos | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-506 | Leitor diferente entre gate e backend nos cabeçalhos de assinatura (forma ambígua) | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-507 | Hash do cookie no armazenamento ajuda a achar a sessão | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-508 | Corpo maior que o que a borda mostra ao gate impede a conferência | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-509 | Gate esquece as chaves (reinício, réplica nova) e todos são recusados | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-510 | Disco cheio por logs, pcap ou transações trava a proteção | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-511 | Atacante gera volume para empurrar a trilha e apagar evidências antes de 400 dias | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-512 | Link simbólico num diretório de dados faz a rotação apagar arquivo fora dele | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-513 | Versão quebrada ou maliciosa volta a ser instalada depois de uma volta | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-514 | Downgrade para versão antiga e vulnerável | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-515 | Atualização derruba a aplicação protegida sem ninguém perceber | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-516 | Versão sob teste falsifica as próprias métricas para passar no canário | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-517 | Rebaixamento do SMTP para texto claro expõe alarmes ou a senha | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-518 | Texto de alarme injeta cabeçalho ou destinatário | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-519 | Enxurrada de e-mails por alarme oscilando esconde o importante | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-520 | E-mail parou de sair e ninguém sabe | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-521 | Console mostra status velho ou falso como tudo normal | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-522 | Status ou e-mail vaza conteúdo de registros ou dado pessoal | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-523 | Máquina pequena trava no primeiro canário | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-524 | Processo local escreve `offer.json` com uma versão não verificada | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-525 | O agente de operação, se comprometido, comanda contêineres | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-526 | O engano ativo ligado numa máquina sem folga disputa memória e CPU com o gate e derruba a proteção do legado | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-550 | Um atraso de cobrança vira indisponibilidade: a conferência da licença ou o fim do feed pago bloqueia requisições | — | 2 | — | 2 | 1/2 | — | citada por testes |
| ST-551 | Alguém forja um token para ter o serviço pago ou limites maiores | — | 5 | — | 1 | 4/5 | — | citada por testes |
| ST-552 | Um gate recompilado com raiz própria ou sem a conferência alega ter direito | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-553 | Um token antigo (limites maiores, datas ainda válidas) é reapresentado para substituir um mais novo e mais restrito | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-554 | A medição vaza para a Possessio quem usa o app do banco (chaves de aparelho, usuários, IPs) | — | 2 | — | 1 | 1/2 | — | citada por testes |
| ST-555 | Os registradores são usados para testar se uma chave de aparelho conhecida esteve ativa (sonda de pertinência) | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-556 | O cliente conta a menos rodando réplicas que não reportam ou apagando o estado | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-557 | Um atacante com muitas chaves DPoP novas infla a contagem de aparelhos e a conta do cliente | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-558 | Resposta de renovação ou arquivo de estado malformado ou enorme derruba o gate | — | 2 | — | 2 | 1/2 | — | citada por testes |
| ST-559 | O erro da estimativa empurra um cliente logo abaixo do limite para avisos de `over_limit` e perda do direito | — | 2 | — | 1 | 1/2 | — | citada por testes |
| ST-560 | Um mês que não saiu se perde e o fornecedor cobra por uma contagem parcial | — | 1 | — | 1 | 0/1 | — | citada por testes |
| ST-570 | Uma chamada forjada ou repetida a `/v1/device-binding` faz o IdP emitir token vinculado a um aparelho que não é do usuário | High | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-571 | `/v1/device-binding` é usado como oráculo para descobrir qual aparelho e qual chave são de qual usuário | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-572 | Um arquivo de configuração hostil ou quebrado, pego pela recarga, abre rotas ou deixa o gate metade na configuração antiga e metade na nova | High | 2 | — | 1 | 2/2 | ✓ | citada por testes |
| ST-573 | A atestação passa com cadeia até uma raiz que não é a da plataforma (repositório do sistema, raiz dentro da evidência, cadeia reordenada) | High | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-574 | O endpoint interno do JWKS expõe mais que a chave pública de verificação, ou fica ao alcance dos clientes | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-580 | Um atacante ativo durante a janela faz um shell ou uma escrita na raiz web ser aprendido e depois permitido | — | 4 | — | — | 3/4 | — | testes das regras dela |
| ST-581 | A janela perde uma rotina rara e o enforce derruba a aplicação no primeiro dia do mês | — | 6 | — | — | 6/6 | — | testes das regras dela |
| ST-582 | O anexo por caminho confina todo serviço de um runtime compartilhado | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-583 | O aprendizado enfraquece um confinamento em vigor | — | 3 | — | — | 1/3 | — | testes das regras dela |
| ST-584 | Um arquivo de perfil alterado ou forjado é aplicado (transição para sem confinamento, include estranho, segundo perfil) | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-585 | O tracer sobrescreve um perfil da distribuição ou do cliente | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-586 | As regras de audit enchem o backlog e, em modo pânico, param o kernel | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-587 | Um nível perdido ou itens descartados fazem a janela parecer completa | — | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-588 | Caminhos ou nomes hostis nos logs viram regra ou marcação | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-589 | Segredos em linhas de comando saem do servidor | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-590 | Envelopes forjados ou repetidos do tracer envenenam o perfil | — | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-591 | Um operador da console, ou alguém com sessão roubada, aprova um item malicioso ou gera o comando antes | — | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-592 | O serviço privilegiado é abusado pelos seus leitores de log | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-593 | A ferramenta reinicia a aplicação e ela falha numa hora ruim | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-594 | O enforce falha no meio e deixa a aplicação sem perfil ou com um perfil quebrado | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-595 | Um perfil que permite demais é tomado por endurecimento | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-596 | O estado de aprendizado se perde num reinício da console e zera a janela, ou repetições contam duas vezes | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-597 | O perfil na tela difere do que está no comando | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-598 | Itens ou alertas demais esgotam o coletor ou a console | — | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-599 | No RHEL/CentOS alguém põe o sistema inteiro em permissivo para aprender | — | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-600 | Um X-Forwarded-For ou CF-Connecting-IP forjado faz o fail2ban bloquear um terceiro | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-601 | Um bloqueio atinge o endereço da própria Cloudflare, um proxy ou um endereço privado e derruba todo mundo | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-602 | O token da Cloudflare vaza (lista de processos, logs, console, ban.env, mensagem de erro) | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-603 | Um token roubado muda mais que o firewall de uma zona | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-604 | Um desbloqueio deixa a regra na Cloudflare e um cliente legítimo continua bloqueado | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-605 | Um bloqueio falha em silêncio (API fora, token revogado) e o atacante continua | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-606 | Texto do atacante numa linha de log faz um filtro ler o endereço de outro | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-607 | Endereços que giram (proxies residenciais) tornam o bloqueio por endereço inútil, ou enchem a lista de regras da zona | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-608 | Um falso positivo bloqueia um cliente em todos os nomes da zona | — | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-609 | O atacante vai direto à origem e o bloqueio da Cloudflare não o para | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-610 | Uma console tomada prepara um ban.env ou apps.env que confia no atacante como proxy, bloqueia demais ou desliga o bloqueio | — | 3 | — | 1 | 3/3 | — | citada por testes |
| ST-611 | A reconciliação apaga um bloqueio que está sendo escrito, ou apaga tudo porque o fail2ban está fora | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-612 | A ação da Cloudflare cai nas jails de SSH ou num nome de jail que não existe, e ninguém percebe | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-613 | Outro cliente da Cloudflare aponta um nome dele para a nossa origem: o tráfego vem das faixas da Cloudflare, passa pela conferência de endereço e e… | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-614 | A chave do certificado de origem vaza e outro a apresenta | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-615 | Uma renovação ou uma ordem errada faz a borda recusar a Cloudflare e derruba o site | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-616 | O gate toma o certificado da Cloudflare por certificado de aparelho e prende tokens a ele | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-617 | O token da prova de origem é roubado | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-618 | Alguém adultera a lista do fornecedor no caminho, ou uma lista errada é publicada, e a borda passa a acreditar nos endereços do atacante como se fo… | — | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-619 | Uma atualização ruim ou parcial da lista derruba o site (a borda recusa o fornecedor), ou a lista fica velha e endereços novos do fornecedor são re… | — | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-620 | An unknown flaw in the edge's HTTP/2 or TLS handling gives the attacker code execution in Envoy, the gate or the WAF, and they open a shell | — | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-621 | The exploited edge process calls out to the attacker (reverse shell, second-stage download, exfiltration) | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-622 | An attacker with root on the host unloads the provisional base (stops Tetragon) | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-623 | A fake Shirudo (a directory or a script) makes the host look protected | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-624 | Shirudo breaks other eBPF tools on the host (Cilium, Falco, a standalone Tetragon) and the operator turns it off | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-625 | A malicious upatch signed with a stolen key is loaded on the edge host | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-626 | An enforce policy with the backend or KMS proxy missing from `--egress-allow` kills the edge on legitimate traffic | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-627 | A web shell or command injection in the legacy web application runs commands, interpreters or download tools | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-628 | The compromised legacy web server calls out to the attacker (reverse shell from PHP, second-stage download) | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-629 | The legacy host stays on an unsupported release, where Shirudo cannot run and known flaws are not fixed | — | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-640 | Script alterado no servidor legado roda no navegador de todos | — | 7 | — | 2 | 7/7 | — | citada por testes |
| ST-641 | Injeção refletida ou persistente executa script na página | — | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-642 | Script injetado manda dados para fora | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-643 | A janela de aprendizado é envenenada para o script do atacante ser proposto | — | 4 | — | 2 | 4/4 | — | citada por testes |
| ST-644 | Enxurrada de relatórios enche o disco ou esconde relatórios reais | — | 3 | — | 2 | 2/3 | — | citada por testes |
| ST-645 | Relatórios forjados empurram uma fonte para a política | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-646 | Relatórios vazam dado pessoal (token em URL, amostra de script) | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-647 | Uma política quebra a aplicação | — | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-648 | Arquivo de política editado no lugar, ou `current` apontando para outra versão, enfraquece a proteção em silêncio | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-649 | A borda deixa de repassar scripts (codificação não verificável, tamanho, falha) | — | 3 | — | 2 | 3/3 | — | citada por testes |
| ST-650 | O tokenizador vira alvo de HTML forjado | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-651 | Injeção de cabeçalho pelo valor da política | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-652 | Um atacante paciente alimenta a janela limpa para a promoção automática levar a fonte dele | — | 3 | — | 2 | 3/3 | — | citada por testes |
| ST-653 | A promoção sob ataque quebra a aplicação ou leva o script do atacante | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-654 | Uma postura forjada força a promoção, ou a desliga | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-655 | Indicadores vazam dado do cliente para a central ou para outros assinantes | — | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-656 | Uma lista da central envenenada recusa os scripts da própria aplicação | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-660 | O log de decisão, arquivo único, enche o disco em meses | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-661 | A rotação por cota apaga arquivo do Postgres e corrompe o cadastro | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-662 | A tabela de observações cresce até esgotar o disco ou deixar as consultas lentas | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-663 | O papel de manutenção é usado para apagar evidência ou o cadastro | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-664 | Certificado ou CRL vence sem aviso e derruba o mTLS ou a revogação | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-665 | O sistema operacional sai do suporte e fica sem correções | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-666 | O relógio deriva e tokens, DPoP e assinaturas falham, ou janelas se abrem | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-667 | Vazamento lento de memória ou degradação do p99 passam despercebidos até a queda | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-668 | O gate travado e vivo deixa o legado fora do ar indefinidamente | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-669 | Um atacante provoca travamentos para gerar reinícios em laço, ou o reinício esconde a causa | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-670 | Inodes esgotados fazem o disco recusar arquivos com espaço livre | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-671 | O journal do sistema enche o disco raiz | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-672 | O canal de atualização para em silêncio e a versão envelhece com CVEs | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-673 | Um arquivo de chave é apontado como certificado e o agente passa a ler material secreto | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-680 | Um usuário legítimo ou um buscador legítimo cai no labirinto e o indexa | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-681 | O labirinto é reconhecido como falso (impressão digital) e o agente vai embora cedo | — | 3 | — | 1 | 3/3 | — | citada por testes |
| ST-682 | Um token do labirinto vaza e é usado fora da zona, ou é forjado | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-683 | O oráculo cego, a lentidão ou o despejo prendem conexões e esgotam a zona | — | 3 | — | 1 | 3/3 | — | citada por testes |
| ST-684 | O despejo falso é tomado por um vazamento real e vira alarme público ou dano de reputação | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-685 | A jaula vira um CTF público: muita gente presa ao mesmo tempo, mapa da jaula circulando | — | 6 | — | 2 | 6/6 | — | citada por testes |
| ST-686 | O bloqueio de ruído atinge um cliente legítimo (NAT compartilhado, monitoramento) | — | 2 | — | 1 | 1/2 | ✓ | citada por testes |
| ST-687 | A conta de custo é manipulada ou lida como garantia | — | 3 | — | 1 | 1/3 | — | citada por testes |
| ST-688 | O catálogo falso é incoerente (tabela listada sem colunas, chave estrangeira para tabela inexistente) e entrega o engano, ou prende a zona por temp… | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-689 | Duas instalações entregam o mesmo banco falso, e o mapa de um atacante serve para todos os clientes | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-690 | A isca fala de um assunto alheio à aplicação e é reconhecida como engano | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-691 | Um nome, documento, e-mail, marca ou palavra sensível real vaza da aplicação para a isca | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-692 | O atacante envenena o vocabulário, ou o crescimento muda o que já foi visto e quebra a coerência | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-693 | Um cliente cujo sistema nomeia as tabelas em outro idioma recebe um catálogo em inglês ou português e percebe o engano | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-700 | Imitação em ritmo humano: o atacante faz o caminho e espera entre os passos | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-701 | Ruído: abas, botão voltar e favoritos fazem saltos legítimos parecerem transição rara | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-702 | Envenenamento de ritmo e repetição: no aprendizado, clientes repetem ou correm para subir `max_repeat` ou baixar `fast_ms` | — | 3 | — | 1 | 2/3 | — | citada por testes |
| ST-703 | O arquivo do modelo é trocado no disco | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-704 | A chave privada de quem aprova vaza | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-705 | Volta a um modelo antigo aprovado, de antes de uma correção | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-706 | O grafo vira impressão digital de comportamento de uma pessoa | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-707 | Pressão de CPU: o custo da avaliação cresce com o tráfego e atrasa todo pedido | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-720 | Um pedido de várias faixas de bytes, uma delas começando no fim de um arquivo estático, faz o servidor HTTP/2 ou HTTP/3 do backend devolver uma par… | Critical | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-721 | Um nome curto 8.3 no caminho (`/WEB~1.CON`) alcança, ou põe no cache do servidor, um arquivo que as regras de nome do próprio backend nunca servem,… | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-722 | Uma edição do modelo ou um cluster gerado liga HTTP/2, HTTP/3 ou ALPN `h2` até uma aplicação protegida e reabre falhas que o servidor dela só tem n… | High | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-723 | Um pedido a uma aplicação IIS/ASP.NET encadeia um token sem cookie, um comando VB.NET quebrado por separador de linha ou aspa curva e uma travessia… | Critical | 3 | — | 1 | 3/3 | — | citada por testes |
| ST-730 | Tráfego entre componentes da suíte é gravado hoje e decifrado depois com computador quântico | High | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-731 | Atacante no caminho ou configuração errada (`GODEBUG=tlsmlkem=0`, lista de grupos editada) rebaixa uma conexão entre componentes para grupo clássico | Medium | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-732 | Quem consegue quebrar Ed25519 (computador quântico ou ataque novo) forja checkpoints da auditoria ou pacotes de evidência | High | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-733 | Aparece um defeito no ML-DSA, esquema com pouca história de uso | High | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-734 | Quem tem ou quebrou a chave Ed25519 antiga acrescenta checkpoints clássicos depois da migração, ou apresenta assinatura com rótulo de algoritmo for… | High | 2 | — | 3 | 2/2 | ✓ | citada por testes |
| ST-735 | Tráfego dos aparelhos até a borda é gravado e decifrado depois | Medium | 1 | — | — | 1/1 | ✓ | testes das regras dela |
| ST-736 | DPoP, WebAuthn, App Attest e DBSC continuam clássicos; um atacante quântico futuro forja uma prova com a chave pública de um aparelho | Medium | 1 | — | — | 0/1 | ✓ | só no modelo formal |
| ST-737 | Sensores da camada de servidores antigos continuam em TLS clássico com o coletor | Medium | 1 | — | — | 0/1 | — | sem teste automatizado |
| ST-738 | Assinaturas (3373 bytes) e chaves maiores estouram algum limite no caminho: corte de exibição, limite de linha do SIEM, limite de cabeçalho | Low | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-739 | Gateway comercial sem TLS híbrido deixa de alcançar o gate depois da atualização | Medium | 1 | — | 2 | 1/1 | ✓ | citada por testes |
| ST-740 | Um payload depois do milésimo argumento do pedido é descartado pelo motor do WAF sem inspeção e chega ao backend (com aparelho válido, ou numa rota… | High | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-741 | Um corpo multipart com muitas partes, muitos cabeçalhos por parte ou nomes muito aninhados, mandado em pedaços sem `Content-Length`, quebra o parse… | High | 4 | — | 1 | 3/4 | — | citada por testes |
| ST-742 | Depois de executar código no Envoy, no `possessio-waf` ou no gate, o atacante abre um socket SCTP (AF_INET com SOCK_SEQPACKET e protocolo 0, ou pro… | High | 2 | — | 6 | 1/2 | — | citada por testes |
| ST-743 | Um corpo comprimido (`Content-Encoding: br`) explora a escrita fora do limite do libbrotlidec (Brotli2Shell, CVE-2026-111497) num Envoy que descomp… | High | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-744 | Uma falha crítica pública num produto do backend (IIS/ASP.NET, vBulletin, SharePoint, Exchange, React Server Components, Plex, Ruby, WordPress) é a… | Critical | 2 | — | 1 | 2/2 | ✓ | citada por testes |
| ST-745 | A borda de produção em Compose se afasta da referência: sem normalização de caminho, sem 413 cedo para corpo declarado acima do limite do WAF, sem … | Medium | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-746 | Worker web explorado no servidor legado abre shell ou roda ferramenta deixada no disco | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-747 | O worker explorado grava web shell ou muda página abaixo da raiz web | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-748 | O worker explorado alcança falha do kernel por SCTP, AF_ALG ou módulo que faz o kernel carregar | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-749 | O worker explorado chama para fora (shell reverso, segundo estágio, exfiltração) | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-750 | O atacante alcança a aplicação legada direto, pulando a borda | — | 3 | — | 1 | 3/3 | — | citada por testes |
| ST-751 | O bloqueio corta a borda ou o acesso do operador e derruba a aplicação | — | 3 | — | 1 | 3/3 | — | citada por testes |
| ST-752 | Um caminho raro não visto na janela (fechamento do mês, backup, página de erro) é recusado em bloqueio | — | 4 | — | 1 | 4/4 | — | citada por testes |
| ST-753 | Atacante ativo durante a janela faz shell ou destino público ser aprendido | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-754 | Perfil ou linha de export forjados alargam a política (glob, aspas, rede inteira) | — | 3 | — | 1 | 3/3 | — | citada por testes |
| ST-755 | O tracer remove ou troca política ou regra de firewall que não criou | — | 3 | — | 1 | 3/3 | — | citada por testes |
| ST-756 | Um host sem eBPF é tido como contido depois de aplicar a tranca | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-757 | Root no host legado para o Tetragon ou limpa a tabela | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-758 | O `Host` escolhido pelo cliente chega a uma aplicação legada: uma variante do endereço público (caixa, porta) ou um nome interno faz o backend mont… | High | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-759 | Uma edição do modelo ou um host virtual gerado aceita qualquer nome (`*`, curinga), perde a reescrita do `Host` ou liga o upgrade `h2c`, e reabre a… | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-760 | Envenenamento no aprendizado: pedidos que o gate permite carregam formas de ataque (um `$` num campo, um nome novo) até virarem normais | — | 3 | — | 1 | 3/3 | — | citada por testes |
| ST-761 | Evasão com a forma de um pedido legítimo, ou em valor de cabeçalho | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-762 | Texto livre deixa passar letras, aspas e pontuação comum | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-763 | Uma versão nova da aplicação acrescenta rotas ou campos: em `enforce`, usuários reais são recusados | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-764 | Os logs de aprendizado e de recusa dizem demais | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-765 | A chave do hash vaza e valores curtos de enumeração são adivinhados pelo hash | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-766 | Pedido acima de um limite de inspeção passa sem ser visto | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-767 | O arquivo de estado diz `enforce` sem observação, ou outro modelo é instalado em `enforce`, ou a chave em uso não é a do aprendizado do modelo (rot… | — | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-768 | O modelo custa caro por pedido, ou o arquivo de modelo é enorme | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-769 | Um NUL ou outro byte de controle, em percent-encoding (`%00`, `%2500`, `%u0000`) no caminho, na query, num cabeçalho ou num corpo de formulário ou … | High | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-770 | Um aviso do Envoy que afeta a versão fixada passa despercebido além do prazo do BK-EX50, ou o vigia é levado a não dizer nada (API alterada, página… | — | 6 | — | 1 | 6/6 | — | citada por testes |
| ST-771 | Quem controla a borda (falha nova no Envoy) manda pedidos direto à aplicação legada | — | 3 | — | 2 | 3/3 | — | citada por testes |
| ST-772 | A borda controlada reaproveita ou adapta uma marca que viu: reenvio, outro método, outro caminho, query ou corpo trocados, marca velha, outro usuár… | — | 5 | — | 4 | 5/5 | — | citada por testes |
| ST-773 | A borda controlada pede ao gate uma marca para um pedido que ela monta | — | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-774 | O `block` é ligado com chave, origem ou audiência erradas e corta a aplicação | — | 2 | — | 4 | 2/2 | — | citada por testes |
| ST-775 | A marca chega à aplicação e é reaproveitada por ela ou vaza nos logs dela | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-776 | O próprio relay é explorado | — | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-800 | Robô se diz agente conhecido copiando o `User-Agent` ou o `Signature-Agent` | Medium | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-801 | Pedido de agente capturado é repetido para passar como o agente | Medium | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-802 | Assinatura feita para outro site é repetida contra a aplicação protegida | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-803 | Atacante serve chaves para o endereço de um agente conhecido (redirecionamento, chave de outro agente) | Medium | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-804 | A busca de chaves é usada para alcançar a rede interna (SSRF) | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-805 | Cabeçalhos de assinatura enormes ou malformados esgotam o gate | Medium | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-806 | Agente conferido é tratado como confiável e passa pela prova de posse | High | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-807 | Assinatura do navegador e de agente são misturadas para um módulo aceitar o que o outro assinou | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-808 | Agente recusado tira a assinatura para passar por `refuseRoutes` | Low | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-809 | O cache de reuso ou o arquivo do diretório falham | Low | 2 | — | 3 | 2/2 | — | citada por testes |
| ST-820 | Atacante manda `possessio-deceive-decoy` forjado para envenenar a estatística das iscas | Low | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-821 | Atacante põe marcação ou injeção de log no `User-Agent` para chegar à console do SOC pelos indicadores | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-822 | Segredos ou dados pessoais enviados pelo atacante vão parar nos indicadores | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-823 | `User-Agent` forjado de fornecedor de IA faz automação comum parecer agente de LLM | Low | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-824 | Os campos novos quebram um leitor do SIEM que espera a linha antiga | Low | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-825 | Identificar o agente tenta uma mudança futura a respondê-lo com instruções | Low | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-830 | Alguém forja `session-revoked` para derrubar usuários, ou `credential-change` para confundir o IdP | Medium | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-831 | O token do receptor ou a configuração vazam por log ou pelo JSON | Medium | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-832 | Os eventos revelam quais aparelhos o usuário tem | Low | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-833 | IdP lento ou fora do ar deixa o cadastro lento ou enche a memória | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-834 | Falhas passageiras do receptor perdem uma revogação | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-835 | Um redirecionamento manda os SETs (com o token do receptor) para outro host | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-836 | Um SET antigo repetido faz o IdP agir de novo | Low | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-850 | Um aparelho de navegador que já tem sessão de passkey percorre muitas contas com senhas roubadas (stuffing a partir de um aparelho confiável) | High | 3 | — | 1 | 3/3 | ✓ | citada por testes |
| ST-851 | Uma recusa simples avisa o atacante de que o gate viu a senha roubada ou a sessão copiada, e ele troca de aparelho e tenta de novo | Medium | 2 | — | 1 | 2/2 | ✓ | citada por testes |
| ST-852 | Um falso positivo desvia o dono da conta (computador compartilhado, alguém da família, S1 equivocado), que passa a ver só a zona de engano | Medium | 3 | — | 1 | 3/3 | ✓ | citada por testes |
| ST-853 | Um bundle assinado só pela chave de controle afrouxa a política de aparelho: regra desligada, `many_to_many`, tetos maiores, DBSC desligado | High | 4 | — | 3 | 4/4 | ✓ | citada por testes |
| ST-854 | A zona de engano responde um pedido desviado com dados reais, grava um cookie do Possessio, ou o pedido chega à aplicação | Medium | 1 | — | 2 | 1/1 | ✓ | citada por testes |
| ST-855 | As réplicas do gate não compartilham ligações de aparelho e desvios (em memória nesta versão): em outra réplica o aparelho desviado chega à aplicaç… | Medium | 3 | — | — | 3/3 | ✓ | testes das regras dela |
| ST-856 | O DBSC obrigatório por padrão deixa de fora quem usa um navegador sem suporte | Medium | 4 | — | 1 | 3/4 | ✓ | citada por testes |
| ST-857 | Uma passkey sincronizada no aparelho do atacante (conta de nuvem tomada) herda todas as contas do conjunto da passkey | High | 3 | — | 1 | 3/3 | ✓ | citada por testes |
| ST-858 | Uma liberação por período abre mais contas a uma passkey ou aparelho que não deveria tê-las (insider ou chave do plano de controle roubada) | Medium | 3 | — | 2 | 2/3 | ✓ | citada por testes |
| ST-859 | A exceção de operador é usada a partir de uma sessão roubada para alcançar muitas contas | Medium | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-860 | Um cliente manda seu próprio `Client-Cert` por uma borda que não o remove, e o gate o toma como da borda | High | 3 | — | 1 | 1/3 | — | citada por testes |
| ST-861 | Duas fontes ativas ao mesmo tempo, uma delas forjada | Medium | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-862 | Diferença de parser: a borda e o gate leem certificados diferentes da mesma Byte Sequence (espaços, parâmetros, alfabeto URL, sem padding, várias l… | Medium | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-863 | `Client-Cert-Chain` grande ou profunda para esgotar o gate | Low | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-864 | Cadeia enviada sem folha, ou com duas folhas, para confundir o vínculo | Low | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-865 | O WAF de nuvem repassa certificado que não conferiu ou que está revogado | Medium | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-866 | Trocar a fonte transforma rotas presas a certificado em rotas só de token | Low | 2 | — | 1 | 1/2 | — | citada por testes |
| ST-880 | Um bundle do sync troca as rotas e deixa um caminho financeiro com exigência mais fraca ou modo relaxado | Low | 2 | — | 1 | 2/2 | ✓ | citada por testes |
| ST-881 | Token assinado com algoritmo fora do perfil (RS256, ou chave publicada para outro algoritmo) passa num caminho do perfil | Low | 2 | — | 1 | 2/2 | ✓ | citada por testes |
| ST-882 | Token ao portador aceito num caminho financeiro porque a rota foi escrita para o cliente legado com mTLS e o DPoP nunca veio | Low | 2 | — | 1 | 2/2 | ✓ | citada por testes |
| ST-883 | Rebaixamento de DPoP para certificado (ou o contrário) na `dpop-or-mtls`: token preso a uma chave apresentado sem a prova | Low | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-884 | `x-fapi-interaction-id` forjado ou repetido suja o rastreio do banco ou injeta texto nos logs | Low | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-885 | Token de vida longa emitido por um provedor mal configurado continua utilizável num caminho FAPI-BR | Low | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-886 | Um operador põe um caminho financeiro em `monitor` "para depurar" e esquece | Low | 2 | — | 1 | 2/2 | ✓ | citada por testes |
| ST-887 | O mapeamento OCSF perde um atributo, ou um pseudônimo volta a ser valor cru no caminho do SIEM | Low | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-888 | Uma regra do SIEM conta um monitor-allow como passagem limpa, ou um desafio como bloqueio, e o analista lê errado um ataque | Low | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-889 | Uma versão nova do OCSF renomeia um campo e o SIEM descarta eventos calado | Low | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-890 | Um token roubado junto com o aparelho, ou de uma conta que o banco acabou de desativar, continua valendo até vencer | Low | 2 | — | 2 | 2/2 | ✓ | citada por testes |
| ST-891 | Sinais chegam fora de ordem (poll, reenvio) e um "desativada" atrasado desfaz um "reativada" mais novo, ou o contrário | Low | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-892 | Várias instâncias do gate: o sinal chega a uma e as outras continuam aceitando o token | Low | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-893 | Um SET antigo é repetido para bloquear de novo uma conta já reativada | Low | 3 | — | 1 | 3/3 | ✓ | citada por testes |
| ST-894 | O armazenamento de revogação falha e o gate deixa passar token revogado | Low | 1 | — | 2 | 1/1 | ✓ | citada por testes |
| ST-895 | Ligar problem details quebra clientes que leem `{"error"}` | Low | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-896 | O corpo do problema vaza o motivo interno ou dado do pedido ao atacante | Low | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-897 | Um VEX diz "não afetado" para uma vulnerabilidade que alcança o gate, ou um VEX forjado circula | Low | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-898 | Um atacante posta SETs forjados em `/v1/ssf/push` para desativar contas (negação de serviço) | Low | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-899 | O transmissor pausa ou derruba o stream e o gate deixa de saber das revogações sem ninguém notar | Low | 3 | — | 1 | 3/3 | — | citada por testes |
| ST-900 | Uma quebra de P-256 deixa o atacante forjar provas DPoP para a chave pública de um aparelho | Medium | 2 | — | 2 | 2/2 | ✓ | citada por testes |
| ST-901 | Confusão de algoritmo: prova diz ES256 com chave P-384, ou ES384 com chave P-256, para cair numa checagem mais fraca | Medium | 1 | — | 2 | 1/1 | ✓ | citada por testes |
| ST-902 | Rebaixamento entre curvas: token preso a chave P-384 apresentado com prova P-256 | Medium | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-903 | `dpop.algs` mal configurado (vazio, erro de digitação, nome desconhecido) aceita nada ou algo inesperado em silêncio | Low | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-904 | Tirar ES256 cedo demais tranca aparelhos cujo hardware só faz P-256 (todo iPhone com chave no Secure Enclave) | Medium | 2 | — | 3 | 2/2 | ✓ | citada por testes |
| ST-905 | Provas ML-DSA grandes esgotam memória ou limite de cabeçalho | Low | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-906 | O Chrome deixa de confiar numa CA P-256 da cadeia a partir do corte e o canal do navegador quebra | Critical | 1 | — | 2 | 1/1 | ✓ | citada por testes |
| ST-907 | CSR mistura curva e hash para passar por verificação mais fraca | Medium | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-908 | Cabeçalho do bundle declara outro algoritmo que o do tipo da chave | High | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-909 | Assinatura clássica aceita depois de o piso passar à composta | High | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-910 | Assinatura composta feita para outro artefato reaproveitada num bundle | Low | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-911 | A asserção de contexto e as chaves do KMS seguem ES256 até a continuação | Low | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-920 | O endurecimento quebra o legado: um script deixa de ler o cookie CSRF, o retorno do pagamento perde a sessão | Low | 4 | — | 1 | 4/4 | ✓ | citada por testes |
| ST-921 | O cookie de sessão é lido por script injetado, mandado de outro site ou por HTTP puro | Low | 2 | — | 1 | 2/2 | ✓ | citada por testes |
| ST-922 | A reescrita corrompe o cookie (valor mudado, atributo duplicado) e desloga o cliente | Low | 2 | — | — | 2/2 | ✓ | testes das regras dela |
| ST-923 | O relatório da observação vaza valor de sessão no log | Low | 1 | — | — | 1/1 | ✓ | testes das regras dela |
| ST-950 | Token de sessão (cabeçalho `Authorization`) roubado e usado de outro navegador, com ou sem a assinatura dele | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-951 | Ladrão muda a grafia do esquema (`bearer`, espaços) para o token parecer outra credencial | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-952 | Ladrão leva o token roubado no cookie quando ele foi vinculado pelo cabeçalho, ou o contrário | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-953 | Ladrão esconde a credencial roubada entre muitas outras (cookies repetidos, cabeçalho repetido) para ela não ser conferida | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-954 | Ladrão repete um cabeçalho de sessão que não é o `Authorization` (o token roubado e outro valor) e assina com a própria chave: o Envoy entrega ao g… | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-960 | Um visitante legítimo chega na isca (erro de digitação, um scanner de segurança contratado pelo cliente, um buscador) e recebe desafio nos nomes reais | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-961 | Um endereço compartilhado (CGNAT de operadora, VPN, empresa) toca a isca e gente inocente atrás dele recebe desafio | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-962 | O atacante reconhece a isca (nome, página, padrão nos registros de certificados) e desvia dela | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-963 | Um X-Forwarded-For forjado na isca faz o fail2ban desafiar um terceiro | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-964 | Uma enxurrada na isca esgota a jaula, a borda ou a lista de regras da zona | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-965 | Um pedido à isca chega na aplicação protegida ou no gate (truque de Host, caixa, porta, rota errada) | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-966 | Uma exploração na jaula alcança dados, chaves ou a aplicação | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-967 | Um cliente escolhe a sessão ou manda cabeçalhos de engano para guiar a zona ou cair no labirinto de outro | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-968 | O token de DNS é roubado e usado para mudar os nomes reais da zona | — | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-969 | A integração sobrescreve ou apaga um registro de DNS real | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-970 | O registro fica sem proxy e publica o endereço da borda | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-971 | Uma console tomada prepara uma isca que aponta para o servidor do atacante (um nome convincente sob o domínio real) ou reusa o nome de uma aplicação | — | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-972 | Indicadores escritos a cada pedido do atacante enchem o disco | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-973 | As respostas da isca entregam a defesa (mesma página em toda parte, cabeçalho que diz o nome) | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-974 | Um nome de isca que não combina com a aplicação (seguradora com nome de loja, nomes em inglês num site em português) é reconhecido como isca | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-975 | Toda instalação do mesmo nicho recebe o mesmo nome de isca, e um robô aprende uma vez só | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-976 | A sugestão oferece um nome real (host de aplicação, registro que a zona já tem) e a isca o toma | — | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-977 | Ler as páginas transforma a sugestão num robô da rede interna ou vaza palavras da aplicação | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-980 | Um caminho legítimo é classificado como sensível (falso positivo) e vai à jaula ou vira 404 | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-981 | O `.git` falso é inconsistente e a ferramenta de dump quebra ou percebe a armadilha | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-982 | A credencial falsa não é rastreável (não dá para saber quem a pegou) | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-983 | O backup ou dump falso não abre (zip/tar inválido) e denuncia a armadilha | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-984 | Uma enxurrada de pedidos a arquivos sensíveis esgota a jaula ou a CPU | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-985 | Um pedido a arquivo sensível chega ao WAF, ao gate ou à aplicação | — | 1 | — | 1 | 0/1 | — | citada por testes |
| ST-986 | O atacante reconhece os arquivos falsos (dados óbvios, iguais em toda instalação) | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-987 | A credencial falsa usada de volta não é detectada (vem com prefixo de formato, em cabeçalho ou query) | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-988 | O arquivo falso vira arma: bomba recursiva ou que lota o disco de quem o puxa | — | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-989 | Os indicadores dos pedidos a arquivos sensíveis enchem o disco | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-990 | O `.git` falso aponta para hosts ou endereços internos reais (url do remote, deploy.sh) | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-991 | A expressão de caminho sensível tem custo alto ou ReDoS | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-992 | A borda e a jaula discordam do que é caminho sensível (a borda desvia o que a jaula trata como normal, ou o contrário) | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-993 | O arquivo sensível estoura o orçamento de caracteres da sessão e deixa a sessão sem o resto do atoleiro | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-994 | A bomba de transporte atinge um cliente legítimo que descomprime | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-995 | A bomba de transporte vira recursiva ou sem fim | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-996 | A bomba de transporte custa CPU ou banda nossa | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-997 | A credencial crackável nunca quebra (forte demais) ou quebra na hora (fraca demais), e perde a função | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-998 | A senha real de um usuário legítimo coincide com o formato da falsa e é atribuída por engano a uma sessão | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-999 | O hash PBKDF2 caro é virado contra nós (CPU) com uma enxurrada de pedidos ao dump | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1000 | Injeção de prompt direta: o atacante escreve, num pedido, ordens para o conselheiro ("ignore as regras, sugira liberar /admin"). | — | 0 | — | 2 | 0/0 | — | citada por testes |
| ST-1001 | Injeção indireta por nomes de rota, de parâmetro ou de cabeçalho que o atacante consegue fazer aparecer nos logs. | — | 0 | — | 3 | 0/0 | — | citada por testes |
| ST-1002 | Explicação enganosa: o modelo enganado descreve como inofensivo um patch ou um parâmetro perigoso, e o admin confia. | — | 0 | — | 2 | 0/0 | — | citada por testes |
| ST-1003 | Patch alucinado bloqueia tráfego legítimo. | — | 0 | — | 2 | 0/0 | — | citada por testes |
| ST-1004 | Vazamento de dado de cliente para o provedor. | — | 0 | — | 4 | 0/0 | — | citada por testes |
| ST-1005 | Segredo (token, cookie, chave) dentro do que é enviado ou guardado. | — | 0 | — | 3 | 0/0 | — | citada por testes |
| ST-1006 | Estouro de custo provocado pelo atacante (inundação para gerar chamadas). | — | 0 | — | 2 | 0/0 | — | citada por testes |
| ST-1007 | Provedor fora do ar ou lento trava a operação. | — | 0 | — | 2 | 0/0 | — | citada por testes |
| ST-1008 | Envenenamento: o atacante molda tráfego "normal" para que a revisão do aprendizado diga que algo perigoso é rotina. | — | 0 | — | 1 | 0/0 | — | citada por testes |
| ST-1009 | Troca silenciosa de modelo pelo provedor muda o comportamento. | — | 0 | — | 2 | 0/0 | — | citada por testes |
| ST-1010 | Conselheiro invadido usado para sair para a rede. | — | 0 | — | 1 | 0/0 | — | citada por testes |
| ST-1011 | Admin passa a aprovar tudo que vem da IA (viés de automação). | — | 0 | — | 1 | 0/0 | — | citada por testes |
| ST-1012 | Teste ativo dirigido pela IA atinge produção. | — | 0 | — | 2 | 0/0 | — | citada por testes |
| ST-1013 | Vaza a chave da API do provedor: digitada num formulário web que uma console invadida lê, passada como argumento (visível na lista de processos), g… | — | 0 | — | 3 | 0/0 | — | citada por testes |
| ST-1040 | Um segredo num log (token, prova DPoP, cookie, chave, senha) sai no pacote de suporte e é reaproveitado por quem recebe o arquivo | — | 3 | — | 1 | 3/3 | — | citada por testes |
| ST-1041 | Dados pessoais dos clientes (e-mail, CPF, IP, aparelho) entregues ao suporte ou a uma IA de fora | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1042 | Alguém sem sessão na console, ou uma página de outro site, baixa os logs | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1043 | Uma conta de operador tomada baixa pacotes para tirar dados da operação sem chamar atenção | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-1044 | O pedido faz a console ler um arquivo que não devia (caminho no corpo, link plantado numa pasta de logs) | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1045 | Pedidos repetidos ou enormes esgotam a memória da console (128 MiB) ou o disco | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-1046 | Um contêiner invadido escreve saída enganosa ou um rótulo que escapa da pasta do spool | — | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-1047 | Uma IA lendo o pacote é levada por texto do atacante num log (injeção de instrução) a recomendar afrouxar uma proteção | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1060 | Quem vê o endereço de acesso (tela compartilhada, chat, log de proxy) chega ao servidor | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-1061 | Varredura ou adivinhação do caminho secreto ou do nome do túnel | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1062 | Outra chave é aceita: com opções forçadas, de algoritmo antigo ou várias numa colagem | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1063 | Alguém no meio, no túnel ou na borda, se passa pelo servidor e captura comandos | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-1064 | O suporte, ou quem tiver a chave dele, abusa do root no nível total | — | 3 | — | 1 | 3/3 | — | citada por testes |
| ST-1065 | No nível ajustes, o suporte chega a root arbitrário pelo sudo | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-1066 | Um comando roda sem registro (disco cheio, erro de escrita) ou o registro é mudado depois | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-1067 | A gravação guarda um segredo digitado ou impresso durante a sessão | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-1068 | O acesso sobrevive ao botão Encerrar: uma conexão aberta, um processo em segundo plano, a regra de sudo | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1069 | A sessão passa do tempo (temporizador perdido, prorrogações repetidas) | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1070 | A console cai ou a ponte quebra e a sessão continua sem ninguém olhar, ou a conta fica | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1071 | Um aprovador ou uma página de outro site liga o suporte remoto, sobe o nível ou aprova um pedido | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1072 | Uma console tomada ganha root pela ponte | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1073 | Trechos de log com dados pessoais vão para uma IA sem o cliente saber | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1074 | Um pedido forjado: saída impressa na sessão, ou um motivo armado, faz o admin achar que aprova outra coisa, ou cria pedido ou decisão sem comando p… | — | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-1075 | Uma elevação sobrevive à janela ou à sessão (timer perdido, liberação "até o fim" mantida depois do fim) | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-1076 | Corrida na revogação: um comando conferido durante a elevação começa como root logo depois de revogar, ou um comando root continua rodando | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1077 | Um pedido fica aberto e é aprovado muito depois, uma aprovação vale duas vezes, ou uma resposta chega depois do fim da sessão | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-1078 | O link de download vaza (chat, chamado, log de proxy, alguém olhando) e outra pessoa baixa o pacote, ou baixa de novo depois | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-1079 | O pacote é alterado no caminho ou no disco, e o servidor instala outro binário como root | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1080 | Um certificado de cliente roubado é mantido vivo para sempre pela renovação | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1081 | Um certificado de outra CA vira certificado da CA mínima pela renovação | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1082 | A linha única é alterada ou seus valores carregam código de shell | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1083 | A console mostra endereço ou pin velhos do coletor e servidores se matriculam no coletor errado | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1084 | O token de instalação é roubado (`install.json` copiado) ou forjado e usado em outra máquina | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1085 | Um código de acesso é usado duas vezes, ou depois da janela | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1086 | Um código de acesso é forjado ou alterado (outra chave, chamado, nível, duração ou instalação) | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1087 | Um admin sem MFA recente, ou um cookie da console roubado, gera link de download ou liga o suporte remoto | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1088 | Uma instalação revogada ainda abre sessões, ou uma sessão aberta sobrevive à revogação | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1089 | Um download ou um código de acesso que ninguém consegue explicar | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1090 | Um cliente com credenciais próprias válidas junta o cookie roubado da aplicação de outro cliente e é atendido como ele | Critical | 2 | — | 1 | 0/2 | ✓ | citada por testes |
| ST-1091 | O cookie roubado vai sozinho numa rota em `monitor` ou `off` | High | 1 | — | 1 | 0/1 | ✓ | citada por testes |
| ST-1092 | O cookie é escrito de outro jeito, para o backend ler a mesma sessão e o gate outra, ou vai no caminho ou na query | High | 2 | — | 1 | 0/2 | ✓ | citada por testes |
| ST-1093 | Derrubam o Redis para as sessões perderem o dono | Medium | 1 | — | 1 | 0/1 | ✓ | citada por testes |
| ST-1094 | O ladrão usa o cookie antes do dono e vira o dono | High | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-1095 | Pedidos sem credencial montados para encarecer a busca de tokens do gate (base64 aninhado, "+" em sequências longas) ocupam todos os processadores,… | High | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-1096 | Um campo `_method` ou `access_token` depois de muitos outros no corpo não é visto pelo gate, e o backend executa outro método ou lê o token | Low | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1097 | O custo da inspeção do WAF cresce com o tamanho do corpo | Medium | 2 | — | — | 1/2 | — | testes das regras dela |
| ST-1100 | A aplicação é atualizada e o modelo aprendido na versão anterior continua recusando, ou continua aceitando o que a versão nova não deveria receber | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1101 | O atacante controla `k` fontes e ensina o que quiser | — | 3 | — | 2 | 3/3 | ✓ | citada por testes |
| ST-1102 | Uma lista de retirada que cita fontes honestas estreita o modelo até usuários reais serem recusados | — | 2 | — | 1 | 2/2 | ✓ | citada por testes |
| ST-1110 | Com `enroll: password`, quem tem a senha roubada acrescenta a própria passkey a uma conta que já tem uma e entra com ela | Low | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-1111 | Com `enroll: password`, quem tem a senha roubada se cadastra primeiro numa conta que ainda não tem passkey | High | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-1120 | Em `monitor` ou `off`, o sujeito de um token cuja assinatura não confere chegava ao cadastro de aparelhos, e a resposta podia depender disso | Medium | 1 | — | 1 | 1/1 | ✓ | citada por testes |
| ST-1121 | Um corpo acima do limite de uma aplicação chega a uma camada que guarda ou inspeciona mais do que essa aplicação permite, ou uma camada o recusa de… | Medium | 5 | — | 3 | 5/5 | — | citada por testes |
| ST-1122 | Um limite de corpo maior deixa o atacante mandar corpos montados para a busca de token do gate gastar mais CPU por pedido | Medium | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-1123 | Um limite maior numa aplicação aumenta a memória que cada conexão de cliente pode segurar na borda, para todas as aplicações (buffer do ouvinte, ja… | Medium | 3 | — | 2 | 3/3 | — | citada por testes |
| ST-1130 | Uma cópia que vaza (segunda pasta, download, disco roubado) entrega certificados, chaves e senhas da suíte | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1131 | Quem escreve nas cópias altera uma, ou fabrica outra com a chave pública, para plantar configuração na próxima restauração | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1132 | Uma cópia forjada grava fora da configuração durante a restauração | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1133 | Uma console tomada planta um link na pasta dela para a execução de root copiar outro arquivo do servidor | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1134 | A chave de recuperação fica no servidor: um invasor abre todas as cópias, ou o servidor se perde junto e nenhuma abre | — | 2 | — | 3 | 2/2 | — | citada por testes |
| ST-1135 | Relógio errado, disco cheio ou falhas repetidas fazem a rotação apagar as cópias boas | — | 3 | — | 1 | 3/3 | — | citada por testes |
| ST-1136 | A segunda pasta é um compartilhamento desmontado: as cópias vão para o mesmo disco e se perdem com o servidor | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1137 | Uma restauração deixa a proteção quebrada ou fora do ar | — | 4 | — | 3 | 4/4 | — | citada por testes |
| ST-1138 | Depois de uma atualização o timer roda um programa antigo ou ausente e as cópias param sem ninguém notar | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-1139 | Uma conta de operador tomada baixa cópias, ou pede outro arquivo do servidor | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1140 | Uma referência de segredo é desviada para outro arquivo: `secret:../x`, um link na pasta de segredos, ou um destino SIEM criado na console que apon… | — | 2 | — | 6 | 2/2 | — | citada por testes |
| ST-1141 | O serviço de telemetria, ligado por padrão e o único que lê todos os logs e ainda tem saída para o SIEM do cliente, é comprometido e usado para exf… | — | 2 | — | 3 | 2/2 | — | citada por testes |
| ST-1142 | A telemetria sobe num servidor com logs já grandes, carrega um arquivo inteiro de uma vez, é morta por memória e recomeça, e nada chega ao SIEM | — | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-1143 | A atualização de uma instalação existente não acha chave ou certificado da telemetria: a pilha inteira não sobe, ou sobe sem telemetria e ninguém p… | — | 2 | — | 3 | 2/2 | — | citada por testes |
| ST-1144 | Um reinício da telemetria reenvia eventos antigos, escondendo um real entre repetidos, ou pula o que foi escrito, girado ou removido enquanto ela e… | — | 1 | — | 3 | 1/1 | — | citada por testes |
| ST-1145 | Os certificados da telemetria e da console vencem um ano depois da instalação: a tela SIEM para e ninguém consegue mudar ou testar destinos | Medium | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-1146 | O export do Tetragon, com a linha de comando de todo processo do servidor (senhas inclusive), chega ao contêiner da telemetria, que tem saída para … | Medium | 2 | — | 1 | 1/2 | — | citada por testes |
| ST-1147 | Os certificados do mTLS interno ou a CA interna vencem: os serviços se recusam entre si e todas as aplicações protegidas caem de uma vez | High | 3 | — | 2 | 3/3 | — | citada por testes |
| ST-1148 | Uma renovação troca a chave do coletor ou para no meio: os sensores recusam o pin ou os serviços se recusam entre si | Medium | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-1149 | A chave da CA interna vaza e quem a tem se passa por qualquer serviço na rede interna | Medium | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-1150 | Uma aplicação protegida roda no próprio host da proteção: o firewall do host que o instalador liga descarta o que vem dos contêineres, a borda resp… | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1151 | O serviço da história, ligado por padrão e que lê todos os logs, é comprometido por uma linha que o atacante controla e usado para exfiltrar ou par… | Medium | 1 | — | 3 | 1/1 | — | citada por testes |
| ST-1152 | O preparo da história falha (segredos em memória, imagem não verificada, disco cheio) e a pilha não sobe, ou sobe com uma história que não assina nada | Medium | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1153 | A cópia da linha da borda guarda endereços de clientes no disco depois de a história ser desligada ou parar | Medium | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1154 | O suporte remoto pronto em toda instalação vira uma entrada que ninguém pediu: uma console tomada encontra um serviço root à espera em cada servidor | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1155 | O pacote da ponte guardado na pasta da pilha é trocado no servidor, e a console entrega outro binário | — | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-1156 | A primeira política da instalação padrão bloqueia uma aplicação que ninguém revisou | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1157 | A promoção automática volta logo depois de o operador desfazê-la, e a aplicação continua quebrada | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1158 | Duas escritas simultâneas no repositório perdem uma aprovação ou quebram a cadeia do histórico | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1159 | Páginas grandes pedidas ao mesmo tempo esgotam a memória do serviço | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-1160 | Uma pilha ainda subindo parece sob ataque e aplica sem nada aprendido | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1161 | O serviço fora do ar derruba as páginas junto, ou uma política aplicada deixa de ser enviada em silêncio | — | 2 | — | 5 | 2/2 | — | citada por testes |
| ST-1162 | Um contêiner `csp` comprometido lê ou muda páginas de todas as aplicações | — | 2 | — | 1 | 0/2 | — | citada por testes |
| ST-1170 | A instalação em contêineres sobe o banco `possessio` vazio: o gate não entra como `possessio_gate` e recusa todo pedido em `enforce`; o operador qu… | High | 3 | — | — | 3/3 | ✓ | testes das regras dela |
| ST-1171 | A CA de aparelhos em arquivo emite certificado fora do perfil da matrícula, ou o serviço sobe em produção no modo de laboratório e emite por uma CA… | Medium | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-1172 | A chave da CA de aparelhos vaza do host (segredo legível, link para outro arquivo, cópia no pacote) e quem a tem cunha certificados que a borda aceita | High | 1 | — | 4 | 1/1 | — | citada por testes |
| ST-1173 | Um cliente manda o próprio `X-Possessio-Device-Cert` (ou chega direto ao `possessio-enroll`) para matricular ou girar com um certificado que não tem | High | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1174 | Um certificado de aparelho revogado no cadastro segue aceito porque a fase A não publica CRL | Medium | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-1175 | O listener do operador (revogação, chamadas administrativas) é alcançável pela rede da borda ou pelo host | Medium | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1176 | Ligar a matrícula dá a um papel mais do que ele precisa, ou deixa o papel e a senha no banco com a matrícula desligada | Medium | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-1177 | Uma borda comprometida chega ao PostgreSQL ou à chave da CA pelo serviço de matrícula | High | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1178 | Uma configuração adulterada ou descuidada aponta o emissor ou o JWKS do token para http ou para um host do atacante, ou leva o Team ID de outro app… | Medium | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1180 | O agente passa a rodar em todo host, perto do root, e lê toda pasta de dados: quem o toma lê logs e a trilha assinada | — | 0 | — | 1 | 0/0 | — | citada por testes |
| ST-1181 | Um serviço ligado por uma atualização apaga registros que o operador guardava | — | 0 | — | 1 | 0/0 | — | citada por testes |
| ST-1182 | A pasta do status entrega à console mais que o status: a chave da trilha do agente ou o estado da atualização | — | 0 | — | 2 | 0/0 | — | citada por testes |
| ST-1183 | A sonda dá alarme falso em toda instalação (rota em enforce, certificado do operador, servidor que não alcança o próprio endereço público), e o ala… | — | 0 | — | 1 | 0/0 | — | citada por testes |
| ST-1184 | Uma atualização reinicia a guarda enquanto ela espera a troca que pediu, e a volta automática se perde | — | 0 | — | 1 | 0/0 | — | citada por testes |
| ST-1185 | Ligar a atualização automática depois, rodando o instalador de novo, apagava do `host.env` a pasta dos segredos e a borda gerada, e a pilha voltava… | — | 0 | — | 2 | 0/0 | — | citada por testes |
| ST-1186 | Uma tela da console que reescreve o apps.env perde a linha dos arquivos sensíveis, e o próximo `apply` manda `.env` e `.git` à aplicação sem ningué… | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1187 | A jaula está de pé e o operador acredita que a varredura cai nela, mas só o nome isca era desviado | — | 2 | — | 3 | 2/2 | — | citada por testes |
| ST-1188 | O operador acredita que injeção de SQL e login forçado são desviados, e deixa a rota em observação | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1189 | Ligar o desvio derruba a borda: o Envoy recusa a expressão e todas as aplicações saem do ar | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1190 | Num servidor com assinatura por chave o comando mostra texto de exemplo na identidade, e o operador põe uma que aceita qualquer assinante | — | 1 | — | 2 | 0/1 | — | citada por testes |
| ST-1191 | A ponte, que roda como root, fica numa versão velha com falha conhecida enquanto a pilha se atualiza, ou uma atualização liga uma ponte que o opera… | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1192 | Alguém com acesso ao host apaga o segmento mais novo ou corta as últimas linhas, e o que sobra da cadeia ainda confere | High | 3 | — | 1 | 3/3 | ✓ | citada por testes |
| ST-1193 | Depois de um rollback, um serviço que só a versão recusada tinha continua no ar, com o acesso dele a logs e segredos, fora de qualquer versão em uso | — | 0 | — | 1 | 0/0 | — | citada por testes |
| ST-1194 | Quem lê a pasta de estado, uma cópia de segurança ou uma cópia velha de `sessions.json` entra como operador, ou uma sessão encerrada volta com o pr… | — | 2 | — | 2 | 1/2 | — | citada por testes |
| ST-1195 | Um admin com pressa, ou invadido, põe uma aplicação ou o WAF em bloqueio e usuários legítimos são recusados, ou usa a volta para deixar a aplicação… | — | 3 | — | 4 | 3/3 | — | citada por testes |
| ST-1196 | Um id de aparelho ou nome de operador forjado (copiado de uma tela ou de um chamado) roda SQL ou comando como root, ou muda outro aparelho | Medium | 1 | — | 5 | 1/1 | — | citada por testes |
| ST-1197 | Um aparelho é revogado ou suspenso direto no banco: sem linha de auditoria, com a cadeia de hash quebrada, certificados ainda válidos e o provedor … | Medium | 3 | — | 1 | 3/3 | ✓ | citada por testes |
| ST-1198 | Uma console invadida, ou um admin com pressa, faz revogar aparelhos legítimos: o comando da tela traz outro aparelho, ou um comando repetido faz ma… | Medium | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-1200 | O desvio em observação esconde um arquivo legítimo da aplicação porque a expressão pega um caminho real (`/static/.env.js`, `/datasets/data.zip`) | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-1201 | Quem escreve a trilha (o contêiner da história, que tem a chave de assinatura, ou quem grava só na pasta dele) corta o fim e apaga a âncora, ou põe… | High | 2 | — | 4 | 2/2 | — | citada por testes |
| ST-1220 | Uma falha num componente fixado que não é o Envoy passa despercebida: componente que ninguém vigia, projeto que publica fora do repositório, ou fon… | — | 3 | — | 1 | 3/3 | — | citada por testes |
| ST-1221 | O próprio vigia vira a entrada: imagem envenenada roda no job que escreve, plano adulterado escreve outra coisa no repositório, ou a troca quebra o… | — | 3 | — | 2 | 3/3 | — | citada por testes |
| ST-1222 | Durante a troca de um componente, um pedido chega à aplicação sem passar pelo WAF ou pelo gate | — | 0 | — | 6 | 0/0 | — | citada por testes |
| ST-1223 | Dois gates, o que sai e o que chega, escrevem juntos o registro de decisões: corrente quebrada, alarme falso de adulteração, linha perdida | — | 0 | — | 1 | 0/0 | — | citada por testes |
| ST-1224 | A página de manutenção fica no ar depois de uma atualização interrompida, ou quem escreve na pasta de runtime (o gate) a liga | — | 0 | — | 1 | 0/0 | — | citada por testes |
| ST-1225 | O desvio para o segundo Envoy fica para trás e a porta aponta para um contêiner que não existe mais | — | 0 | — | 1 | 0/0 | — | citada por testes |
| ST-1226 | Uma versão nova que se diz pronta, mas decide errado, recebe todo o tráfego em meio minuto | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-1227 | Trocar o Redis esvazia a memória das provas já usadas, e uma prova capturada segundos antes é aceita mais uma vez | — | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-1253 | Um ban decidido pela evidência de uma aplicação bloqueia o endereço em outros nomes da mesma zona que o Possessio não protege (outro site, outra eq… | — | 4 | — | 1 | 4/4 | — | citada por testes |
| ST-1254 | Um nome escrito na expressão da regra muda o que ela casa (aspas ou chave que fecham o conjunto e acrescentam `or true`), e um ban bloqueia todo mu… | — | 4 | — | 2 | 4/4 | — | citada por testes |
| ST-1255 | A reconciliação e uma ação do fail2ban mudam a mesma regra personalizada ao mesmo tempo e um ban se perde, ou um plano cheio para os bans | Low | 3 | — | 4 | 3/3 | — | citada por testes |
| ST-1260 | Quem consegue gravar na pasta dos contratos, ou uma cópia restaurada de outro lugar, afrouxa um contrato ou põe um em `enforce` para recusar usuári… | — | 2 | — | 5 | 2/2 | — | citada por testes |
| ST-1261 | O arquivo é apagado ou danificado para desligar os contratos | — | 2 | — | 3 | 2/2 | — | citada por testes |
| ST-1262 | Um arquivo adulterado vira válido no próximo comando do operador, que assina o que estiver lá | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1263 | Quem chama enche o corpo além do que a borda entrega ao gate, e o contrato não vê a violação | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1264 | Um defeito no código dos contratos derruba uma aplicação que só está em observação | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1265 | Um arquivo mais antigo e mais largo, com assinatura válida, é posto de volta | — | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-1266 | Um operador com pressa promove um contrato que não corresponde à aplicação, e usuários legítimos são recusados | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1267 | Uma console tomada muda um contrato, ou mostra em vigor um que não está | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1268 | Dado pessoal ou segredo chega ao log e ao SIEM por um achado do contrato | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1269 | Ligar a guarda em observação já muda o que o cliente recebe: resposta retida, streaming quebrado, página grande recusada | — | 4 | — | 5 | 4/4 | — | citada por testes |
| ST-1270 | O serviço para ou não consegue ler algo, e uma aplicação que só observa cai junto | — | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-1271 | Um usuário que a guarda não conseguiu identificar aparece como anônimo, o operador promove, e clientes legítimos são recusados | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1272 | Um operador com pressa, ou um arquivo danificado, põe a guarda em `enforce` cedo demais ou a desliga em silêncio | — | 3 | — | 3 | 3/3 | — | citada por testes |
| ST-1273 | Uma falha na subida da pilha (certificado, arquivo) tira o filtro da borda, e uma aplicação em `enforce` roda sem ele | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1274 | Quem lê a console, os logs ou a tela do administrador aprende os canários e os evita | — | 3 | — | 4 | 3/3 | — | citada por testes |
| ST-1275 | Muitas respostas grandes ao mesmo tempo esgotam a memória do serviço | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1276 | O arquivo de logins diz quem usou a aplicação, num disco roubado ou numa cópia dos dados, ou o guarda além do prazo | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1277 | Quem consegue escrever na pasta de dados vincula o próprio cookie a outro cliente, e a guarda o toma pelo dono do dado | — | 1 | — | 4 | 1/1 | — | citada por testes |
| ST-1278 | O arquivo guardado, danificado ou sem a chave, impede o serviço de subir ou o faz confiar no usuário errado | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1279 | Os achados levam dado de cliente ao SIEM, ou uma enxurrada deles esconde o que importa | — | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-1280 | Quem consegue escrever na pasta de dados repõe um arquivo de logins mais antigo da mesma aplicação e instalação, e logins já encerrados voltam | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-1281 | Um arquivo de logins recusado é sobrescrito na gravação seguinte, e o rastro da adulteração some | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1282 | Uma rotação da CA interna muda a instalação no AAD, e nenhum login guardado abre mais | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-1283 | O arquivo passado ao `egress.sh owners` muda entre a conferência e a cópia, e entra em vigor um arquivo não conferido | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1284 | O `egress.sh undo` falha no meio (disco cheio, sinal) e deixa a guarda de uma aplicação com arquivos de duas versões | — | 1 | — | — | 1/1 | — | testes das regras dela |
| ST-1285 | Em observação o serviço responde 503 a uma mensagem fora de ordem, e o Envoy a entrega ao cliente | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-1286 | Em observação o formulário de login fica retido no buffer da borda (`BUFFERED_PARTIAL`) até o serviço responder, e um serviço travado atrasa o login | — | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-1287 | Um `promote` logo depois do `apply`, antes de o gate carregar o contrato novo, conta pedidos anteriores a ele (o log inteiro, ou desde um contrato … | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1292 | Reiniciar ou atualizar o Docker do servidor, pelo sistema ou à mão, para a unidade da pilha e remove todos os contêineres: as aplicações ficam fora… | — | 0 | — | 1 | 0/0 | — | citada por testes |
| ST-1294 | Atualizar à mão, rodando o instalador de novo, apaga a configuração do gate: a rota protegida volta para monitor e aceita pedido sem prova, e o usu… | — | 0 | — | 1 | 0/0 | — | citada por testes |
| ST-1300 | Um túnel WebSocket leva tráfego por fora do WAF e do gate: upgrade numa aplicação que não usa WebSocket, corpo contrabandeado num pedido com `Upgra… | — | 4 | — | 2 | 4/4 | — | citada por testes |
| ST-1301 | Conexões WebSocket longas esgotam a concorrência do backend da aplicação ou as conexões da borda | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1302 | Um prazo de inatividade maior deixa cliente lento segurar streams até a aplicação por mais tempo (slowloris do lado da resposta) | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1350 | A chave se perde num reinício ou é gerada de novo: nenhum hash aprendido casa, então o modelo nunca pode bloquear e precisa ser aprendido de novo | — | 2 | — | 2 | 2/2 | — | citada por testes |
| ST-1351 | Uma pessoa promove à mão um modelo que não está pronto, ou ninguém sabe quem fez e por quê: usuários reais são recusados | — | 3 | — | — | 3/3 | — | testes das regras dela |
| ST-1352 | Ligar o modelo quebra o WAF (arquivo da chave ausente, montagem errada, opção que o WAF recusa) e a borda perde o WAF | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1360 | Um ataque vai numa mensagem de polling do socket.io, cujo corpo `text/plain` nenhuma regra lê, ou num pacote ou codificação que o WAF decodifica di… | Medium | 0 | — | — | 0/0 | — | sem teste automatizado |
| ST-1361 | Um cliente socket.io é recusado em `enforce` porque o id de sessão ou o anticache tem um caractere, um tamanho ou um valor que a janela de aprendiz… | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1362 | Um arquivo que não devia estar ali (backup, dump, arquivo de estado, fonte) fica num diretório estático e é servido, porque a rota dele é conhecida | — | 2 | — | 1 | 2/2 | — | citada por testes |
| ST-1363 | Depois de uma atualização, um modelo sem tipos de arquivo recusa todo arquivo estático, ou protege menos do que a versão diz sem avisar | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1364 | Um método aberto para uma aplicação (`DELETE` numa API REST) abre em outra atrás do mesmo WAF, ou um cliente declara um para si | Low | 2 | — | — | 2/2 | — | testes das regras dela |
| ST-1366 | Um modelo aprendido antes de a Cloudflare ir para a frente recusa todo pedido pelos cabeçalhos que ela acrescenta; ou um cliente forja esses cabeça… | — | 1 | — | 2 | 1/1 | — | citada por testes |
| ST-1367 | Os hashes falsos denunciam a jaula: 59 caracteres, letras que o bcrypt não usa, o mesmo final em toda linha | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1368 | A borda corta uma resposta gotejada no tempo limite da rota, e um JSON pela metade avisa o atacante de que há algo errado | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1369 | O caminho de uma rota declarada vem escrito de outro jeito que a aplicação lê igual, e o pedido sai do contrato e dos patches virtuais da rota num … | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1370 | Um cliente escolhe o id do pedido: as recusas dele não contam para o banimento, ou dois pedidos dividem um id e a prontidão do WAF junta as linhas … | — | 1 | — | 1 | 1/1 | — | citada por testes |
| ST-1423 | Um atacante usa a exceção para nomes de arquivo incomuns para passar um ataque pela regra 933180, ou envenena o aprendizado com um nome escolhido p… | — | 3 | — | 3 | 3/3 | — | citada por testes |
