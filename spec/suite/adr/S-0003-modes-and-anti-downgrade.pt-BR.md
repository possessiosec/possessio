# S-0003 · Modos por rota, enforce por padrão, monitor expira

[English](S-0003-modes-and-anti-downgrade.md) · **Português (Brasil)**

- Status: **aceito** pelo mantenedor em 2026-11-27 · proposto em 2026-11-27
- Contexto: nem todos os clientes existentes podem ser atualizados de uma só vez. Por isso, a adoção precisa de um período em que requisições sem vínculo ainda passam e são medidas. Porém, um modo monitor deixado ligado indefinidamente equivale à proteção desligada. O módulo DBSC já adotou `enforce` como padrão, com `monitor` explícito.
- Decisão: toda rota está em `off`, `monitor` ou `enforce`; o padrão é `enforce`. `monitor` e `off` exigem um responsável e uma data de expiração (≤ 30 dias) e passam a `enforce` quando ela vence, com alarmes antes. Em todos os modos, qualquer coisa vinculada (um token com `cnf`, um dispositivo registrado, uma sessão DBSC vinculada) é recusada sem a sua proof. O modo é apenas configuração do servidor (BK-X1..X6).
- Alternativas rejeitadas: `monitor` como padrão (falha aberta por omissão); uma chave de modo global (um único flag desliga todo o ambiente); capacidade sinalizada pelo cliente (o atacante escolhe o caminho mais fraco).
- Consequências: um `monitor` expirado pode quebrar clientes que nunca foram atualizados. Isso é intencional e fica visível por meio de alarmes. Os planos de rollout devem agendar as renovações de expiração de forma consciente.
