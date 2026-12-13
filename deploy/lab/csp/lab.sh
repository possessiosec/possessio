#!/bin/bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Laboratório do possessio-csp (S-0054): legado vulnerável (Bun), possessio-csp (Go, no host) e Envoy (Docker),
# Chromium pelo Playwright. Percorre: aprendizado em report-only -> candidata -> enforce -> script adulterado ->
# rollback -> sob ataque, o lado automático promove sozinho. Tudo derrubado no fim (trap). Saída: $LAB/evidencias/resultado.json.
#   LAB=/caminho/no/disco/externo ENVOY_IMAGE=<imagem local> PLAYWRIGHT_BROWSERS_PATH=... PLAYWRIGHT_MODULE=... deploy/lab/csp/lab.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd -P); root=$(cd "$here/../../.." && pwd -P)
LAB=${LAB:?defina LAB num disco de trabalho}; mkdir -p "$LAB/bin" "$LAB/evidencias"; store="$LAB/store"; rm -rf "$store" "$LAB/csp.jsonl"
EDGE=http://localhost:18380; envoy_img=${ENVOY_IMAGE:-envoyproxy/envoy:v1.34-latest}
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; docker rm -f csplab-envoy >/dev/null 2>&1 || true; }
trap cleanup EXIT
say() { printf '\n== %s\n' "$*"; }

say "build"
(cd "$root/go" && go build -o "$LAB/bin/possessio-csp" ./cmd/possessio-csp)
csp="$LAB/bin/possessio-csp"

say "versão 1: aprendizado em report-only, scripts em monitor"
# Só report-uri no laboratório: com report-to o Chromium usa a Reporting API, que só entrega a endpoint HTTPS, e
# ignora report-uri. Em produção (HTTPS) o possessio-csp declara os dois.
cat > "$LAB/v1.json" <<JSON
{"version":1,"learnClients":1,"auto":{"attackLookbackMinutes":0},"apps":[{"id":"legado","hosts":["localhost:18380","127.0.0.1:18380"],"routes":[
 {"prefix":"/","reportOnly":"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; report-uri /__possessio/csp-report","learn":true,"scripts":{"mode":"monitor"}}]}]}
JSON
"$csp" approve -dir "$store" -file "$LAB/v1.json" -by lab -reason "aprendizado"

say "sobe legado, possessio-csp e Envoy"
CSPLAB_PORT=18300 bun "$here/backend.ts" > "$LAB/backend.log" 2>&1 & pids+=($!)
"$csp" serve -dir "$store" -events "$LAB/csp.jsonl" -listen 127.0.0.1:9193 -health 127.0.0.1:9005 > "$LAB/csp.log" 2>&1 & pids+=($!)
# configuração passada como texto (--config-yaml): a VM do Docker pode não enxergar o disco externo
docker run --rm -d --name csplab-envoy --add-host=host.docker.internal:host-gateway -p 127.0.0.1:18380:8080 \
  "$envoy_img" --config-yaml "$(cat "$here/envoy-csp-lab.yaml")" --log-level warn >/dev/null
for i in $(seq 1 40); do curl -s --noproxy '*' -o /dev/null "$EDGE/" && break; sleep 0.5; done

say "A. aprendizado (nada bloqueado; XSS ainda roda, mas é relatado)"
A=$(bun "$here/browser.ts" "$EDGE"); echo "$A"
ae=$(curl -s --noproxy '*' http://127.0.0.1:18300/__lab/seen)
curl -s --noproxy '*' -o /dev/null -H 'accept-encoding: gzip, br' "$EDGE/js/app.js"; ae=$(curl -s --noproxy '*' http://127.0.0.1:18300/__lab/seen)
echo "accept-encoding que chegou ao legado: $ae"
sleep 1

say "candidata (só o que foi visto; nunca unsafe)"
"$csp" candidate -events "$LAB/csp.jsonl" -app legado > "$LAB/evidencias/candidata.json"; cat "$LAB/evidencias/candidata.json"
"$csp" candidate -events "$LAB/csp.jsonl" -app legado -as-policy -dir "$store" > "$LAB/draft.json"

say "versão 2: candidata em enforce, scripts em enforce"
bun -e '
const d = JSON.parse(await Bun.file(process.argv[1]).text());
for (const a of d.apps) for (const r of a.routes) { r.enforce = r.reportOnly + "; report-uri /__possessio/csp-report"; delete r.reportOnly; r.scripts.mode = "enforce"; r.learn = false; }
await Bun.write(process.argv[2], JSON.stringify(d, null, 2));' "$LAB/draft.json" "$LAB/v2.json"
"$csp" approve -dir "$store" -file "$LAB/v2.json" -by lab -reason "candidata aprovada"
sleep 6
B=$(bun "$here/browser.ts" "$EDGE"); echo "$B"

say "C. app.js adulterado no legado"
curl -s --noproxy '*' "http://127.0.0.1:18300/__lab/tamper?on=1" >/dev/null
C=$(bun "$here/browser.ts" "$EDGE"); echo "$C"

say "D. rollback para a versão 1"
curl -s --noproxy '*' "http://127.0.0.1:18300/__lab/tamper?on=0" >/dev/null
"$csp" rollback -dir "$store" -by lab -reason "teste de rollback"
sleep 6
D=$(bun "$here/browser.ts" "$EDGE"); echo "$D"
"$csp" status -dir "$store" > "$LAB/evidencias/status.json"

say "E. sob ataque: o lado automático promove a rota em aprendizado na hora"
mkdir -p "$LAB/l7/current/envoy/possessio/l7"; echo 100 > "$LAB/l7/current/envoy/possessio/l7/paranoia"
"$csp" auto -dir "$store" -events "$LAB/csp.jsonl" -state "$LAB/state" -posture-root "$LAB/l7" -every 1s > "$LAB/auto.log" 2>&1 & autopid=$!; pids+=($autopid)
sleep 3; kill "$autopid" 2>/dev/null || true
cat "$LAB/auto.log"; cp "$LAB/state/auto-status.json" "$LAB/evidencias/auto-status.json"
sleep 6
E=$(bun "$here/browser.ts" "$EDGE"); echo "$E"
"$csp" status -dir "$store" > "$LAB/evidencias/status.json"

say "eventos"
cut -c1-220 "$LAB/csp.jsonl" | tee "$LAB/evidencias/eventos.txt" | tail -25
bun -e '
const [A,B,C,D] = process.argv.slice(1, 5).map(s => JSON.parse(s));
const E = JSON.parse(process.argv[8]);
const auto = JSON.parse(await Bun.file(process.argv[9]).text());
const ev = (await Bun.file(process.argv[5]).text()).trim().split("\n").map(l => JSON.parse(l));
const xssHash = "sha256-" + new Bun.CryptoHasher("sha256").update("window.xss=1").digest("base64");
const r = {
  "A: report-only não bloqueia nada": A.home.appOK && A.home.inlineOK && A.xss.inline && A.cspReportOnly && !A.csp,
  "A: relatório de XSS chegou": ev.some(e => e.event === "csp.violation" && e.violation.disposition === "report" && e.violation.blocked === "inline"),
  "A: script injetado não foi aprendido": !(await Bun.file(process.argv[7]).text()).includes(xssHash),
  "B: página legítima funciona em enforce": B.home.appOK && B.home.inlineOK && B.appStatus === 200 && !!B.csp,
  "B: XSS injetado bloqueado (script e handler)": !B.xss.inline && !B.xss.handler,
  "B: relatório de bloqueio chegou": ev.some(e => e.event === "csp.violation" && e.violation.disposition === "enforce"),
  "C: script adulterado recusado na borda": C.appStatus === 403 && !C.home.appOK && C.home.stolen === null,
  "C: evento script.changed": ev.some(e => e.event === "script.changed" && e.refused),
  "D: rollback volta à versão 1 (report-only)": !!D.cspReportOnly && !D.csp,
  "E: sob ataque a rota foi promovida sozinha": auto.underAttack && /under attack/.test(auto.lastAction ?? "") && !!E.csp,
  "E: página legítima continua funcionando": E.home.appOK && E.home.inlineOK && E.appStatus === 200,
  "E: XSS bloqueado depois da promoção": !E.xss.inline && !E.xss.handler,
};
console.log(JSON.stringify(r, null, 2));
await Bun.write(process.argv[6], JSON.stringify({ A, B, C, D, E, resultado: r }, null, 2));
if (Object.values(r).some(v => !v)) process.exit(1);' "$A" "$B" "$C" "$D" "$LAB/csp.jsonl" "$LAB/evidencias/resultado.json" "$LAB/evidencias/candidata.json" "$E" "$LAB/evidencias/auto-status.json"
