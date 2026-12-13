# S-0053 · Base protegida obrigatória na máquina da borda e do gate; Shirudo como base completa

[English](S-0053-protected-base.md) · **Português (Brasil)**

- Status: **proposto**
- Contexto: a borda (Envoy), o WAF e o gate ficam expostos à rede antes de qualquer autenticação. Um ataque de rede
  ainda desconhecido contra essa pilha (uma falha no tratamento de HTTP/2 do Envoy que vire execução de código, um
  "http2shell") passa por todas as camadas da própria suíte, porque elas rodam dentro do processo atacado. O S-0011
  deixou o runtime shielding opcional e o Shirudo como integração futura, sem documentação verificada. A
  documentação do projeto Shirudo foi lida agora: é código aberto (BSD-2), da OpenAI com a Cisco, sem agente, com
  "upatches" BPF assinadas (ML-DSA-87) carregadas sobre uma cadeia selada no boot; exige kernel com a ABI de
  carregador BPF assinado e patches próprios, TPM 2.0 e UKI com Secure Boot; o próprio projeto diz que ainda não é
  para produção, e nenhum kernel de distribuição atende hoje. Uma upatch mira um caminho vulnerável conhecido; contra
  o ataque desconhecido o que funciona é conter o depois: impedir que o processo explorado execute outro programa ou
  abra conexão para fora.
- Decisão:
  1. A máquina da proteção só recebe o Possessio sobre uma **base protegida**. O `install.sh` recusa sem ela e não
     tem opção para pular; o `start.sh` recusa host preparado sem base registrada (BK-PB01, BK-PB08).
  2. **Base completa** = Shirudo com `shirudo status --check` confirmando a cadeia e as duas upatches da suíte
     carregadas: `possessio-edge-exec` (Envoy, gate e WAF não executam programa) e `possessio-edge-egress` (só
     conectam no loopback, nas redes do Docker e nos destinos do host). O operador gera e assina com a própria chave
     (BK-PB02..PB04).
  3. Enquanto o Shirudo não roda em kernel de distribuição, **base provisória** = Tetragon com as políticas da suíte
     para exec e saída de rede da borda, começando em monitor e passando a enforce (Sigkill). O host fica marcado
     como provisório no `host.env`, no `check` e no resumo do assistente (BK-PB06, BK-PB07).
  4. As duas bases se excluem: num host com Shirudo o Tetragon não carrega políticas e o instalador recusa
     `--tetragon` (BK-PB05).
  5. O servidor legado não muda: o sensor continua sem eBPF (inotify e auditd), como no S-0026. Quando o operador
     protege um servidor web legado com o Shirudo, a suíte entrega duas upatches para ele (o servidor web e seus
     descendentes só executam programas da lista e só conectam nas redes da lista), e o sensor relata, lendo só
     arquivos, se o host está pronto para o Shirudo e para qual versão suportada migrar (BK-PB09..PB11).
- Alternativas rejeitadas: exigir o Shirudo já, sem exceção (hoje bloquearia toda instalação: kernel de
  desenvolvimento, TPM e boot assinado obrigatórios, e o projeto se declara pré-lançamento); manter opcional como no
  S-0011 (não atende ao objetivo de ter a base em toda instalação); confiar só em WAF e limites de L7 (rodam no mesmo
  caminho que o ataque e não veem um exploit de parser).
- Emenda o S-0011: o item 7 (runtime shielding opcional) e a alternativa rejeitada "Shirudo obrigatório" passam a
  valer como descrito aqui para a máquina da proteção; o resto do S-0011 continua.
- Consequências: o instalador exige Tetragon ou Shirudo em toda máquina da proteção; plataformas gerenciadas sem
  agente eBPF deixam de servir como máquina da borda; o destino de saída do backend e do proxy do KMS vira
  configuração obrigatória para o enforce (`--egress-allow`); ataques de volume e de esgotamento de HTTP/2 continuam
  com o S-0029, porque a base contém o pós-exploração, não a negação de serviço.
