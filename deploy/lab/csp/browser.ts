// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
//
// Passo de navegador do laboratório do possessio-csp: abre a página e a busca com XSS refletido no Chromium e
// imprime, em JSON, o que rodou (app.js, script inline, script injetado) e o status do app.js.
//   bun browser.ts <base-url>
const pw: any = await import(process.env.PLAYWRIGHT_MODULE ?? "playwright");
const base = process.argv[2] ?? "http://localhost:18380";
// --short-reporting-delay: o Chromium entrega os relatórios da Reporting API em lote, com atraso de até 1 min
const browser = await pw.chromium.launch({ args: ["--short-reporting-delay"] });
const ctx = await browser.newContext();
const page = await ctx.newPage();
let appStatus = 0;
const consoleCSP: string[] = [];
page.on("response", (r: any) => { if (r.url().includes("/js/app.js")) appStatus = r.status(); });
page.on("console", (m: any) => { if (/Content Security Policy|Refused/.test(m.text())) consoleCSP.push(m.text().slice(0, 160)); });
await page.goto(base + "/", { waitUntil: "load" });
await page.waitForTimeout(300);
const home = await page.evaluate(() => ({ appOK: (window as any).appOK === 1, inlineOK: (window as any).inlineOK === 1, stolen: (window as any).stolen ?? null }));
const hr = await fetch(base + "/");
const headers: Record<string, string> = Object.fromEntries(hr.headers.entries());
const xssURL = base + "/search?q=" + encodeURIComponent("<script>window.xss=1</script><img src=x onerror=\"window.xss2=1\">");
await page.goto(xssURL, { waitUntil: "load" });
await page.waitForTimeout(300);
const xss = await page.evaluate(() => ({ inline: (window as any).xss === 1, handler: (window as any).xss2 === 1 }));
await page.waitForTimeout(3000); // dá tempo aos relatórios
await browser.close();
console.log(JSON.stringify({ home, appStatus, xss, csp: headers["content-security-policy"] ?? null,
  cspReportOnly: headers["content-security-policy-report-only"] ?? null, consoleCSP: consoleCSP.length }));
