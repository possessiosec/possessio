// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
//
// Bateria de navegador da assinatura transparente (S-0046, spec/suite/browser-sign.md §9). Roda contra o
// possessio-bslab (proxy com o gate em processo) na frente de uma aplicação legada. Sem nenhuma ação do usuário:
// cada navegador abre a aplicação limpa, recebe a página de partida, instala o Service Worker, cria a chave e
// segue assinando login, formulário, fetch, XHR, imagem e WebSocket.
//
//   PLAYWRIGHT_MODULE=<caminho do playwright> BSLAB=http://localhost:18443 bun tools/bsig-lab/browsers.ts [chromium firefox webkit chrome]
//
// Variáveis: BSLAB (origem do proxy), BSLAB_DIRECT (a aplicação sem o proxy, para comparar a latência),
// BSLAB_APPSW=1 (o proxy foi subido com -app-sw /app-sw.js), BSLAB_DVWA=1 (o alvo é o DVWA do laboratório legado).

type Result = { browser: string; check: string; ok: boolean; detail: string };

const pw: any = await import(process.env.PLAYWRIGHT_MODULE ?? "playwright");
const origin = process.env.BSLAB ?? "http://localhost:18443";
const direct = process.env.BSLAB_DIRECT ?? "";
const appSW = process.env.BSLAB_APPSW === "1";
const dvwa = process.env.BSLAB_DVWA === "1";
const wanted = process.argv.slice(2).length ? process.argv.slice(2) : ["chromium", "firefox", "webkit"];
const results: Result[] = [];
// BSLAB_IGNORE_TLS=1: proxy em HTTPS com a CA sorteada do laboratório (WebKit só guarda cookie Secure em HTTPS)
const ctxOpts = process.env.BSLAB_IGNORE_TLS === "1" ? { ignoreHTTPSErrors: true } : {};

function rec(browser: string, check: string, ok: boolean, detail = "") {
  results.push({ browser, check, ok, detail });
  console.log(`${ok ? "ok  " : "FALHA"} ${browser.padEnd(8)} ${check}${detail ? " — " + detail : ""}`);
}

async function launch(name: string) {
  if (name === "chrome") return pw.chromium.launch({ channel: "chrome" });
  return pw[name].launch();
}

async function login(page: any) {
  await page.waitForURL(/\/login/, { timeout: 20000 });
  await page.click("#go");
  await page.waitForURL((u: URL) => u.pathname === "/", { timeout: 20000 });
}

async function legacyApp(name: string) {
  const browser = await launch(name);
  try {
    const ctx = await browser.newContext(ctxOpts);
    const page = await ctx.newPage();
    const t0 = Date.now();
    await page.goto(origin + "/" + (appSW ? "?appsw=1" : ""));
    await login(page);
    rec(name, "primeiro acesso: partida, SW, chave e login sem ação do usuário", true, `${Date.now() - t0} ms até a aplicação`);
    if (appSW) await page.goto(origin + "/?appsw=1");
    await page.waitForFunction(() => (window as any).__results, null, { timeout: 30000 });
    const r = await page.evaluate(() => (window as any).__results);
    rec(name, "página controlada pelo SW", r.controlled === true, JSON.stringify(r.controlled));
    rec(name, "fetch POST com corpo (Content-Digest)", r.fetchPost === '{"valor":42}', String(r.fetchPost));
    rec(name, "XHR GET com sessão", r.xhr === "ana", String(r.xhr));
    rec(name, "imagem do mesmo site (no-cors vira same-origin)", r.img === "ok", String(r.img));
    rec(name, "WebSocket com bilhete", r.ws === "pong:ping", String(r.ws));
    if (appSW) {
      rec(name, "SW da aplicação responde o que é dele", r.appSW === "from-app-sw", String(r.appSW));
      rec(name, "fetch do SW da aplicação sai assinado", r.appSWPassThrough === "via-app-sw", String(r.appSWPassThrough));
    }
    rec(name, "tempo do app.js (fetch+XHR+img+WS)", true, `${r.ms} ms`);

    await page.click("#send");
    await page.waitForSelector("#done", { timeout: 20000 });
    rec(name, "formulário POST (navegação assinada)", (await page.textContent("#done"))?.includes("transferido 10 por ana") ?? false, "");

    // cookie roubado, sem assinatura: o gate recusa (BK-BS31)
    const cookies = await ctx.cookies(origin);
    const sid = cookies.find((c: any) => c.name === "PHPSESSID");
    const stolen = await fetch(origin + "/api/me", { headers: { cookie: `PHPSESSID=${sid?.value}` } });
    rec(name, "cookie roubado sem assinatura é recusado", stolen.status === 401 && stolen.headers.get("possessio-bs-error") === "bsig.UNSIGNED_BOUND",
      `${stolen.status} ${stolen.headers.get("possessio-bs-error")}`);

    // cookie roubado num outro navegador (outra chave): recusado e apagado lá; a vítima segue
    const thief = await browser.newContext(ctxOpts);
    await thief.addCookies([{ name: "PHPSESSID", value: sid?.value, url: origin }]);
    const tp = await thief.newPage();
    await tp.goto(origin + "/");
    await tp.waitForURL(/\/login/, { timeout: 20000 });
    const left = (await thief.cookies(origin)).find((c: any) => c.name === "PHPSESSID");
    rec(name, "cookie roubado em outro navegador cai no login", !left || left.value !== sid?.value, `cookie ${left ? "trocado" : "apagado"}`);
    await thief.close();
    const again = await page.evaluate(async () => (await (await fetch("/api/me")).json()).user);
    rec(name, "vítima continua com a sessão", again === "ana", String(again));

    // armazenamento limpo (SW e IndexedDB): nova chave, o cookie antigo não serve mais; login de novo
    await page.evaluate(async () => {
      for (const r of await navigator.serviceWorker.getRegistrations()) await r.unregister();
      await new Promise((res) => {
        const q = indexedDB.deleteDatabase("possessio-bs");
        q.onsuccess = q.onerror = q.onblocked = () => res(null);
      });
    });
    await page.goto(origin + "/");
    await login(page);
    await page.waitForFunction(() => (window as any).__results, null, { timeout: 30000 });
    const r2 = await page.evaluate(() => (window as any).__results);
    rec(name, "armazenamento limpo: nova chave, novo login, tudo assinado de novo", r2.xhr === "ana" && r2.ws === "pong:ping", JSON.stringify(r2));

    if (direct) {
      const d = await ctx.newPage();
      await d.goto(direct + "/login");
      await d.click("#go");
      await d.waitForFunction(() => (window as any).__results, null, { timeout: 30000 });
      const rd = await d.evaluate(() => (window as any).__results);
      rec(name, "latência: app.js sem proxy (referência)", true, `${rd.ms} ms`);
    }
  } catch (e) {
    rec(name, "execução", false, String(e).split("\n")[0]);
  } finally {
    await browser.close();
  }
}

async function dvwaApp(name: string) {
  const browser = await launch(name);
  try {
    const ctx = await browser.newContext(ctxOpts);
    const page = await ctx.newPage();
    const t0 = Date.now();
    await page.goto(origin + "/login.php");
    await page.waitForSelector("input[name=username]", { timeout: 30000 });
    rec(name, "DVWA: partida, SW e página de login", true, `${Date.now() - t0} ms`);
    await page.fill("input[name=username]", "admin");
    await page.fill("input[name=password]", "password");
    await page.click("input[name=Login]");
    await page.waitForURL(/index\.php/, { timeout: 30000 });
    rec(name, "DVWA: login (POST com user_token) assinado", true, page.url());
    await page.goto(origin + "/security.php");
    await page.selectOption("select[name=security]", "low");
    await page.click("input[name=seclev_submit]");
    await page.goto(origin + "/vulnerabilities/exec/");
    await page.fill("input[name=ip]", "127.0.0.1");
    await page.click("input[name=Submit]");
    const pre = await page.textContent("pre").catch(() => "");
    rec(name, "DVWA: formulário do exec assinado chega ao legado", (pre ?? "").includes("127.0.0.1"), (pre ?? "").slice(0, 40).replace(/\s+/g, " "));
    const sid = (await ctx.cookies(origin)).find((c: any) => c.name === "PHPSESSID");
    const stolen = await fetch(origin + "/vulnerabilities/exec/", { method: "POST", headers: { cookie: `PHPSESSID=${sid?.value}; security=low`, "content-type": "application/x-www-form-urlencoded" }, body: "ip=127.0.0.1;id&Submit=Submit" });
    rec(name, "DVWA: cookie roubado sem assinatura é recusado", stolen.status === 401, `${stolen.status} ${stolen.headers.get("possessio-bs-error")}`);
  } catch (e) {
    rec(name, "execução", false, String(e).split("\n")[0]);
  } finally {
    await browser.close();
  }
}

for (const name of wanted) {
  await (dvwa ? dvwaApp(name) : legacyApp(name));
}
const failed = results.filter((r) => !r.ok);
console.log(JSON.stringify({ total: results.length, failed: failed.length }));
process.exit(failed.length ? 1 : 0);
