# S-0065 · Cookies do legado endurecidos na borda (RFC 6265bis)

[English](S-0065-cookie-flags.md) · **Português (Brasil)**

- Status: **proposto** 2026-12-10 (o mantenedor definiu fases de adoção de padrões abertos, todas transparentes ao cliente; endurecer cookies é a fase 2: adoção alta, ganho médio); aguardando aceite do mantenedor
- Contexto: aplicação web legada muitas vezes põe o cookie de sessão sem `Secure`, `HttpOnly` ou `SameSite`. O gate decide sobre pedidos e nunca via as respostas; nada na borda corrigia os cookies.
- Decisão: [cookie-flags.pt-BR.md](../cookie-flags.pt-BR.md), `BK-CK01..CK08`. (1) Um pacote puro que acrescenta os atributos que faltam em cada `Set-Cookie` e nunca muda nome, valor nem atributo escrito pela aplicação; (2) `observe` por padrão, caminho a caminho, exceções por cookie e atributo; (3) roda no processador de cabeçalhos de resposta da borda, junto da CSP adaptativa (S-0054).
- Alternativas rejeitadas: pôr no ext_proc do WAF (o WAF não pode mudar o tráfego, `mutation_rules.disallow_all`, e a bateria confere); reescrever o `SameSite` que a aplicação escolheu (quebra retorno de pagamento e de login); renomear cookies para `__Host-` (a aplicação lê o nome antigo); um processador de resposta só para cookies (mais um salto por resposta).
- Consequências: nenhum código de motivo novo; o achado da observação leva só nome do cookie e atributos. Ameaças ST-920..ST-923. Lean: `Suite/CookieFlags.lean`.
- Risco residual: cookie escrito por JavaScript nunca passa pela borda; enquanto o processador de resposta da S-0054 não estiver na main, a política não é aplicada ao tráfego.
