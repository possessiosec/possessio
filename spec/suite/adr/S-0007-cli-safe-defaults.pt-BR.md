# S-0007 · CLI com padrões seguros

[English](S-0007-cli-safe-defaults.md) · **Português (Brasil)**

- Status: **aceito** pelo mantenedor em 2026-11-27 · proposto em 2026-11-27
- Contexto: um gerador que produz um laboratório funcional em um único comando também é a forma mais rápida de colocar chaves de laboratório em produção. Um diagnóstico que envia headers forjados é uma ferramenta de ataque se apontado para qualquer destino.
- Decisão: `init` gera material de laboratório por padrão, rotulado e de curta duração, recusado por um gate de produção. O perfil de produção referencia segredos externos e exige KMS. As rotas começam em `enforce`, e as rotas de adoção em `monitor` com expiração. `doctor` é somente leitura. Sondagens ativas exigem `--probe`, rodam apenas contra hosts configurados, com chaves de laboratório e um header marcador (BK-L10..L25).
- Alternativas rejeitadas: um único perfil para tudo; `doctor` com sondagens ativas por padrão; geração local de chaves de produção.
- Consequências: a configuração de produção exige mais etapas, por design. Os resultados das sondagens são reconhecíveis nos logs.
