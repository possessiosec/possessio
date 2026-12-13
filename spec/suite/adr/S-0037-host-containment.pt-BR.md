# S-0037 · Contenção no servidor: saída fechada por padrão pelo fence, e pasta web que se cura por um `possessio-heal` privilegiado e separado

[English](S-0037-host-containment.md) · **Português (Brasil)**

- Status: **aceita** pelo mantenedor em 2026-11-29 (cartão de decisão; proposta no mesmo dia). O mantenedor pediu: saída fechada depois de aprender o que a aplicação precisa; sob ataque, só tráfego interno e destinos vistos há muito tempo; uma página na console com as máquinas restritas, as regras em vigor e as tentativas bloqueadas com contagem; e um servidor web que se cura, disponível só sob ataque ("congelar agora"), com uma lista de hashes de arquivos legítimos, quarentena e restauração, limitado às pastas do servidor web.
- Contexto: depois que há código rodando no servidor legado, a borda fica cega. O sensor (S-0016) já observa arquivos e bypass; o fence (S-0017) já aplica regras de firewall de entrada com comandos assinados, simulação e desfazer.
- Decisão: [host-containment.pt-BR.md](../host-containment.pt-BR.md), `BK-N200..N251`. (1) O sensor aprende os destinos de saída (nomes para a internet, endereços para os internos), só em períodos limpos, com o primeiro conjunto assinado por um operador. (2) O fence ganha uma capacidade `egress`, ligada em separado, no gancho de saída, resolvendo ele mesmo os nomes permitidos. (3) Uma tabela de política por postura; endereços de metadados e resolvedores estranhos sempre bloqueados. (4) A lista boa é a linha de base do sensor mais uma cópia boa no coletor, alterada só com aviso de publicação. (5) "Congelar agora" só em `paranoia`: primeiro a diferença é mostrada, depois quarentena do que não está na lista e restauração do que mudou, repetidas em até 10 s, por um novo binário root opcional `possessio-heal`. (6) Descongelar exige duas assinaturas.
- Variante 1, rede interna sob ataque:
  - **A (na spec)**: em `paranoia` só ficam abertos os destinos internos aprendidos; um destino interno nunca visto é bloqueado com alarme, porque o movimento lateral acontece ali.
  - B (a primeira redação do mantenedor): a faixa interna inteira fica aberta sob ataque.
- Variante 2, quando a lista boa é tirada:
  - **A (na spec)**: mantida antes do ataque, alterada só com aviso de publicação.
  - B (a primeira redação do mantenedor): registrada na hora de congelar. Um arquivo plantado antes do congelamento entraria como legítimo.
- Variante 3, quem cura:
  - **A (na spec)**: um binário separado `possessio-heal`, para o fence manter a regra de nunca ler arquivos da aplicação (BK-N110).
  - B: uma capacidade do aplicador privilegiado do perfil de hardening (S-0031). Menos binários, mais privilégio num processo só.
  - C: dentro do fence. Recusada: quebra a BK-N110 e o escopo fixo dele.
- O mantenedor não se pronunciou sobre estas três variantes; a A está aplicada e cada uma é reversível.
- Alternativas recusadas: o sensor aplicando (ele é sem privilégio e não aceita comando, por desenho); regras por endereço para destinos de internet (serviços de e-mail e de nuvem mudam); esvaziar a quarentena sozinho (é evidência); congelar pastas de tempo de execução (envios, sessões, cache).
- Consequências: regras `BK-N200..N251`; ameaças ST-330..ST-339; um segundo componente root no servidor legado para quem ligar a cura; o coletor guarda uma cópia da pasta web (código-fonte e possivelmente segredos) e precisa protegê-la; o escopo fixo do fence (BK-N114) é estendido por uma tabela separada, não alterado; página nova na console por servidor.
- Risco residual: um atacante com root para os dois componentes (o silêncio é o sinal); exfiltração por um destino permitido (ST-332); o `possessio-heal` é um processo root que escreve arquivos (ST-336, classificado como alto).
