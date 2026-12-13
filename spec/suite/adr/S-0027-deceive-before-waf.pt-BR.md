# S-0027 · Deceive antes do WAF: origem desviada vai para a zona de engano sem passar pelo `possessio-waf`

[English](S-0027-deceive-before-waf.md) · **Português (Brasil)**

- Status: **aceito** pelo mantenedor em 2026-11-29 (cartão de decisão "Deceive antes do WAF") · proposto em 2026-11-29 a partir da lacuna L14 do laboratório DVWA. S-0018 a S-0026 estão reservados para outros trabalhos.
- Contexto: o S-0021 põe o `possessio-waf` antes do `ext_authz` em todas as rotas (BK-WAF10), e a decisão de desvio fica no gate (BK-V10). Então todo pedido de uma origem que o gate já desviou passa antes pelo WAF. Quando leva uma carga que o CRS conhece, quem responde é o WAF, com `403 request refused`, e não a zona de engano. O atacante descobre que há um WAF, aprende quais cargas são recusadas, e a zona perde os indicadores que o BK-V42 manda ao SOC. Alguns caminhos de varredura (`.env`, `.git/config`, `db.sql`) também param no WAF e nunca contam para o BK-V10.
- Decisão: uma **consulta de desvio** só de leitura roda antes do WAF.
  - Ela só responde "esta sessão já tem um desvio em vigor?" (`Diversion.Active` em `go/deceive`). Nunca classifica, nunca conta e nunca cria desvio: decidir desviar continua sendo do gate (BK-V10). Sessão fixa, `maxSession`, lista de exceções, liberação (BK-V14) e capacidade (BK-V13) valem como no `Decide`.
  - Com desvio em vigor, ela põe o cabeçalho interno de desvio e limpa o cache de rota; o Envoy então escolhe a rota da zona, que desliga por rota o `ext_proc` (o WAF) e o `ext_authz` principal. A zona não tem rota para a produção (BK-V12), então pular o WAF ali não expõe nada real.
  - Todo outro pedido (sem desvio, rota em `off` ou `monitor`, origem liberada) segue a cadeia normal: WAF, depois gate com guard e deceive. O primeiro desvio de uma origem continua sendo decidido pelo gate depois do WAF, então um pedido que o WAF bloqueia nunca começa um desvio sozinho.
  - O cabeçalho de desvio é só interno (`internal_only_headers` na configuração de rotas): se o cliente mandar, ele sai antes de qualquer filtro.
  - A consulta **falha aberta para a cadeia normal** (`failure_mode_allow: true` só nesse filtro). Fora do ar, uma origem desviada volta a passar pelo WAF e pelo gate, que continuam recusando ou desviando; nada chega ao backend que a cadeia normal não deixaria passar. É o único filtro da cadeia que pode falhar aberto, porque só consegue mandar um pedido para a zona, nunca para o backend.
  - Regras: BK-V18 em [deceive.pt-BR.md](../deceive.pt-BR.md) e BK-WAF18 em [waf.pt-BR.md](../waf.pt-BR.md).
- Opções consideradas:
  - **A (aceita)**: consulta do deceive antes do WAF, como acima.
  - B: manter o WAF primeiro e aceitar que o atacante desviado veja recusas do WAF (como ficou no S-0021).
  - C: o próprio WAF consultar o estado do deceive e pular a inspeção de sessões desviadas: acopla o WAF ao estado do gate e põe uma entrada de decisão dentro do WAF.
  - D: transformar casamentos do WAF em sinal de desvio: útil depois (o BK-V42 já manda indicadores para regras do WAF no sentido contrário), mas sozinho não tira o 403 que a origem desviada vê.
- Consequências: mais uma chamada por pedido antes do WAF (no laboratório, um `ext_authz` HTTP em loopback; em produção ela fica no adaptador do deceive no gate, que ainda não existe, L10), uma checagem de deriva em `go/waf/envoy_test.go` (havendo consulta de desvio, ela vem antes do `ext_proc`, e toda rota para a zona desliga `ext_proc` e `ext_authz`), e o laboratório DVWA mostra os dois caminhos: o atacante confirmado fica na zona e um atacante novo encontra o WAF. O Envoy de referência ainda não tem zona de engano; ele recebe o filtro quando o adaptador do gate existir.
- Risco residual: enquanto a consulta estiver fora, um atacante desviado pode voltar a ver recusa do WAF (volta à opção B por esse tempo). Aceito, porque a alternativa é falhar fechado num componente que só escolhe a zona.
