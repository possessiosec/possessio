# Laboratório da assinatura do navegador (S-0046)

Tudo roda no Mac, com binários e navegadores fora do repositório (no Sabrent). Nada aqui é para produção.

1. Compile o laboratório: `cd go && go build -o <dir>/possessio-bslab ./cmd/possessio-bslab`.
2. Suba a aplicação legada mínima e o proxy com o gate:
   - `possessio-bslab legacy -listen 127.0.0.1:18091`
   - `possessio-bslab proxy -listen 127.0.0.1:18443 -backend http://127.0.0.1:18091`
   - variações: `-app-sw /app-sw.js` (SW da aplicação), `-challenge` (sob ataque), `-tls-ca <arquivo>` (HTTPS com CA sorteada; necessário para o WebKit e o Safari do iPhone), `-backend http://127.0.0.1:18090 -cookies PHPSESSID` (DVWA do laboratório legado).
3. Instale o Playwright fora do repositório (`bun add -d playwright` numa pasta própria, `PLAYWRIGHT_BROWSERS_PATH=<pasta> bunx playwright install chromium firefox webkit`).
4. Rode: `PLAYWRIGHT_MODULE=<pasta>/node_modules/playwright/index.mjs BSLAB=http://localhost:18443 bun tools/bsig-lab/browsers.ts chromium firefox webkit chrome`.
   - `BSLAB_APPSW=1` com o proxy em `-app-sw`; `BSLAB_DVWA=1` contra o DVWA; `BSLAB_IGNORE_TLS=1 NODE_TLS_REJECT_UNAUTHORIZED=0` com `-tls-ca`; `BSLAB_DIRECT=http://localhost:18091` mede a aplicação sem o proxy.
5. Safari do iPhone: `xcrun simctl keychain <udid> add-root-cert <ca.pem>` e `xcrun simctl openurl <udid> https://localhost:<porta>/autologin`; o log JSON do proxy mostra cada pedido assinado (`"ua":"safari-ios"`).

Resultados e números: [spec/suite/browser-sign.pt-BR.md §9](../../spec/suite/browser-sign.pt-BR.md#9-testes).
