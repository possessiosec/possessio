# Base protegida na máquina da borda e do gate (`BK-PB`)

[English](protected-base.md) · **Português (Brasil)**

Decisão: [S-0053](adr/S-0053-protected-base.pt-BR.md). Código: `deploy/container/install.sh` (`detect_base`,
`apply_tetragon`), `deploy/hardening/compose/start.sh`, `deploy/hardening/tetragon/standalone/`,
`deploy/hardening/shirudo/`. Lab: `deploy/hardening/lab/protected-base/`.

## 1. Por quê

Envoy, WAF e gate são o primeiro código que o atacante alcança. Todo controle da suíte (DPoP, mTLS, WAF, limites de
L7, desafio) roda dentro deles ou atrás deles, então um exploit desconhecido no tratamento de HTTP/2 ou TLS da borda
que vire execução de código passa por todos de uma vez. Patch fecha a falha conhecida; para a desconhecida, a
proteção tem de vir de baixo do processo: o sistema operacional precisa recusar o que um processo da borda explorado
faz em seguida. Na prática são duas coisas: abrir um shell ou rodar uma ferramenta baixada (exec) e chamar o
atacante (shell reverso, download do segundo estágio, exfiltração).

## 2. Dois níveis

| Nível | O que é | Quando |
|---|---|---|
| Completa | Shirudo com a cadeia confirmada por `shirudo status --check` e as upatches da suíte `possessio-edge-exec` e `possessio-edge-egress` carregadas | Host com kernel que tenha a ABI de carregador BPF assinado, TPM 2.0 e UKI com Secure Boot (requisitos do próprio Shirudo) |
| Provisória | Tetragon com as políticas standalone da suíte para exec e conexões de saída de `envoy`, `possessio-gate` e `possessio-waf`, primeiro em monitor, depois em enforce (Sigkill) | Todo outro host suportado, até o Shirudo rodar em kernel de distribuição |
| Nenhuma | Recusado | — |

A base completa recusa a ação (`EPERM`) antes de ela acontecer; a provisória mata o processo no gancho, o que também
impede a ação mas reinicia o contêiner, e um exploit repetido vira um jeito de derrubar a borda. As duas registram o
evento. Resultado do lab: [deploy/hardening/lab/protected-base](../../deploy/hardening/lab/protected-base/README.pt-BR.md).

## 3. Requisitos

As regras BK-PB01 a BK-PB08 estão na tabela da versão em inglês (§3). Em resumo: sem base protegida o instalador
recusa e não há opção para pular (PB01); o Shirudo só conta com `status --check` bem-sucedido e as duas upatches
carregadas (PB02, PB03); a suíte entrega as upatches como fonte e o operador gera e assina com a própria chave (PB04);
Shirudo e `--tetragon` não andam juntos (PB05); na base provisória o `apply` põe monitor na primeira vez e mantém
enforce depois (PB06); a saída da borda só vai para loopback, redes do Docker e os destinos de `--egress-allow`
(PB07); o `start.sh` recusa host preparado sem base registrada (PB08). Para o servidor web legado protegido pelo
Shirudo, a suíte entrega mais duas upatches: o servidor web e tudo que descende dele só executam os programas de uma
lista e só conectam no loopback, nas redes privadas e numa lista (PB09); o sensor do legado diz, lendo só arquivos,
se o Shirudo está presente e se o host está pronto para ele (PB10), e recomenda a versão do sistema para onde migrar
quando a atual saiu do suporte ou sai em menos de um ano (PB11). Sem o comando do Shirudo e sem agente Tetragon, o `install.sh prepare` e o assistente instalam sozinhos o Tetragon
da versão fixada, pelo pacote oficial da release, conferindo o SHA-256 fixado antes de extrair e sem rodar o script
baixado (PB13). Antes de baixar, conferem os requisitos mínimos (amd64 ou arm64, kernel 5.4+ ou 4.18 do Enterprise
Linux 8, BTF, eBPF e kprobes no kernel, lockdown fora de `confidentiality`, fora de contêiner, systemd, espaço em
disco); faltando algum, não instalam nada, param e listam cada requisito não atingido, com o que o host tem e o que
fazer (PB14). O Shirudo nunca é instalado pelo instalador, porque troca o kernel e o boot; com ele presente, o
Tetragon não é instalado (PB15).

## 4. Critérios de aceitação

Os mesmos cinco da versão em inglês (§4): recusa sem base, Shirudo adulterado ou sem upatches recusado, saída com os
destinos do host, `start.sh` recusando host sem base e, no lab, um exploit de rede contra um serviço da borda que vira
execução de comando contido pela base; um site PHP legado com injeção de comando e web shell contido pelas upatches
do legado, com a função legítima funcionando; e a recomendação de versão certa para CentOS, Ubuntu e afins.

## 5. Ameaças

As ameaças ST-620 a ST-629 estão na tabela da versão em inglês (§5), com a mesma mitigação e risco residual. A negação
de serviço contra HTTP/2 (rapid reset, CONTINUATION flood) não é pós-exploração e fica com o S-0029.

## 6. Servidor web legado

A regra do legado continua: o Possessio não muda o servidor e o sensor não usa eBPF. Quando o operador decide proteger
esse servidor com o Shirudo, a suíte entrega as upatches do servidor web e o sensor mostra se o host está pronto e para
qual versão migrar quando não está. A maioria dos legados roda versões mais antigas que os requisitos do Shirudo, então
o caminho comum é: o sensor recomenda a versão, o operador atualiza, depois instala o Shirudo com essas upatches.

Onde o kernel do legado roda eBPF (5.8 ou mais novo com BTF) e o Tetragon está instalado, o servidor legado não
precisa esperar o Shirudo: [shirudo-legacy.pt-BR.md](shirudo-legacy.pt-BR.md) (`BK-SL`) aprende o perfil do worker em
observação, recusa fora dele depois das regras de promoção e tranca a porta da aplicação para a borda.

## 7. Estado da implementação

Na tabela da versão em inglês (§6). O que falta: as upatches foram compiladas e verificadas como BPF LSM comum no Ubuntu 24.04
(kernel 6.8), recusando exec e saída com `EPERM`, mas ainda não geradas, assinadas e carregadas com o toolchain do
Shirudo, que exige o kernel com carregador assinado e TPM; e a política de saída do Tetragon não filtra destino IPv6. As upatches do legado foram verificadas do mesmo jeito
(BPF LSM comum, contêiner com Apache e PHP), ainda sem o toolchain do Shirudo.
