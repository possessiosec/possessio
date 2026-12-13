# S-0060 · Dar nome ao agente de IA dentro da zona de engano

[English](S-0060-deceive-agent-id.md) · **Português (Brasil)**

- Situação: **proposta**
- Contexto: agentes de IA atacam aplicações protegidas, e pesquisas recentes mostraram formas de dizer qual ferramenta ou modelo está por trás de uma sessão. A zona de engano marca agentes de LLM pelo caminho só para leitores (BK-V32), e o módulo de iscas nas respostas vai mandar `possessio-deceive-decoy` com cada desvio que causar. Detalhes: [deceive-agent-id.pt-BR.md](../deceive-agent-id.pt-BR.md).
- Decisão: a zona acrescenta quatro campos opcionais aos indicadores: rótulo de ferramenta de uma tabela fechada (nunca o `User-Agent`), se algum valor do pedido vem mascarado como os harnesses de agente fazem, e o tipo da isca e se ela voltou pela mesma sessão (BK-AID01..AID04). Rótulo de fornecedor de IA marca a sessão como agente de LLM nas métricas. Nenhuma isca nova, nenhuma instrução ao agente, nenhum caminho de saída (BK-AID05).
- Alternativas recusadas: guardar trecho do que o agente digitou para comparar estilo de escrita (guarda texto do atacante, pode ter dado de terceiros); pedir ao agente que se declare no documento de arquivo (conteúdo de isca novo, é do módulo de iscas); identificar pelo texto gerado pelo modelo (exige perfis de referência que a suíte não tem e seria chute).
- Consequências: linhas de indicador podem ficar mais longas; as antigas não mudam. A zona lê o corpo do pedido até o teto de corpo dela, com tempo-limite de leitura.
- Questão aberta ao mantenedor: nenhuma.
