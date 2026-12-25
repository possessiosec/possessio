// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
//
// Legacy application with a broken authorization check (IDOR) for the output guard laboratory: any logged-in user
// reads any record. Loopback only.
const CANARY: Record<string, string> = { "1": "pcAAAAAAAAAAAAAAAAAAAAAAAAAA", "2": "pcBBBBBBBBBBBBBBBBBBBBBBBBBB" };
const pad = (n: number) => "<p>row of the page</p>\n".repeat(Math.ceil(n / 23));
Bun.serve({
  hostname: "127.0.0.1",
  port: Number(process.env.EGRESSLAB_PORT ?? 18301),
  idleTimeout: 30,
  async fetch(req) {
    const u = new URL(req.url);
    const id = u.searchParams.get("id") ?? "1";
    const html = { "content-type": "text/html" };
    switch (u.pathname) {
      case "/login.php": {
        const user = new URLSearchParams(await req.text()).get("username") ?? "";
        return new Response(null, { status: 302, headers: { location: "index.php", "set-cookie": `SID=s-${user}; Path=/` } });
      }
      case "/conta/":
        return new Response(`<td>${CANARY[id]}</td>`, { headers: { ...html, "x-seen-ae": req.headers.get("accept-encoding") ?? "none" } });
      case "/conta/grande": // the canary only at the end of a page larger than the edge's buffer
        return new Response(pad(300_000) + CANARY[id], { headers: html });
      case "/conta/gz":
        return new Response(Bun.gzipSync(Buffer.from(CANARY[id])), { headers: { ...html, "content-encoding": "gzip" } });
      case "/conta/eventos": // server-sent events: the first must arrive before the last is sent
        return new Response(new ReadableStream({
          async start(c) {
            for (let i = 0; i < 4; i++) { c.enqueue(`data: ${i}\n\n`); await Bun.sleep(400); }
            c.close();
          },
        }), { headers: { "content-type": "text/event-stream" } });
      case "/grande":
        return new Response(pad(300_000), { headers: html });
    }
    return new Response("ok\n");
  },
});
