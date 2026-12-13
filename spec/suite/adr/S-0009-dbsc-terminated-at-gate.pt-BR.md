# S-0009 · DBSC terminado no gate para apps web legadas

[English](S-0009-dbsc-terminated-at-gate.md) · **Português (Brasil)**

- Status: **aceito** pelo mantenedor em 2026-11-27 · proposto em 2026-11-27
- Contexto: um app web já pronto emite o próprio cookie de sessão e não será alterado para falar DBSC. Quase todo o DBSC é do lado do servidor e cabe no gate.
- Decisão: o gate observa as respostas de login do app, adiciona o registro DBSC quando o app define o cookie de sessão, vincula `hash(app cookie)` à sessão e à chave DBSC, e exige o cookie DBSC de curta duração nos caminhos protegidos. O cookie do app sozinho nunca autoriza um caminho protegido em `enforce`, nem em `monitor` depois de vinculado. Navegadores sem suporte são detectados por comportamento (BK-D10..D42).
- Alternativas rejeitadas: alterar o app (fora da premissa da suíte); uma extensão de navegador (não implantável nos clientes); detectar suporte por `User-Agent` (falsificável).
- Consequências: o gate precisa ver as respostas de login (fica no caminho da resposta); o suporte dos navegadores ao DBSC é limitado hoje (**provável**: principalmente Chrome no desktop), então a medição em `monitor` vem primeiro; a versão do draft fixada pode mudar os nomes no wire (BK-D41).
