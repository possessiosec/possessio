#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Ensaio de ponta a ponta da atualização automática (S-0012, S-0047 §5), sem publicar nada e sem rede externa:
# um GitHub simulado por HTTPS local serve releases com os mesmos caminhos do github.com, os pacotes saem do
# bundle.sh e são assinados com uma chave de teste (cosign), e rodam de verdade o update.sh (busca e executor) e a
# guarda do possessio-ops. A "pilha" de cada versão é um servidor de saúde que responde a versão (o runner troca o
# start.sh, que precisaria de imagens assinadas e de LSM). Sem root e sem Docker.
#
#   deploy/container/test/update.e2e.sh     # precisa de go, python3, openssl, curl e cosign v2.6.5 no PATH
#
# Cenários: N -> N+1 sozinho; assinatura de outra chave recusada; pacote adulterado recusado; versão que quebra a
# saúde volta sozinha e fica marcada ruim; a mesma versão oferecida de novo é recusada; versão velha não é oferecida.
# ok e bad sempre retornam 0: o padrão "teste && ok || bad" não cai no bad por engano.
# shellcheck disable=SC2015
set -euo pipefail
repo=$(cd "$(dirname "$0")/../../.." && pwd)
# Caminho canônico: o TMPDIR do macOS termina em "/" e o data_dir do possessio-ops só aceita caminho limpo.
W=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/possessio-update-e2e.XXXXXX")" && pwd -P)
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; [ -f "$W/app.pid" ] && kill "$(cat "$W/app.pid")" 2>/dev/null || true; }
trap cleanup EXIT
pass=0 fail=0
ok() { echo "  ok   $*"; pass=$((pass + 1)); }
bad() { echo "  FALHA $*"; fail=$((fail + 1)); }
free_port() { python3 -I -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
GH=$(free_port) APP=$(free_port)
export COSIGN_PASSWORD=""

echo "== preparo (pasta $W)"
(cd "$W" && cosign generate-key-pair --output-key-prefix canal >/dev/null 2>&1 && cosign generate-key-pair --output-key-prefix outra >/dev/null 2>&1)
mkdir -p "$W/rel" "$W/env"
mk() { # mk <versão> <chave> [saúde]
  printf 'POSSESSIO_VERSION=%s\nPOSSESSIO_ENSAIO_SAUDE=%s\n' "$1" "${3:-200}" >"$W/env/$1"
  "$repo/deploy/container/bundle.sh" --release-env "$W/env/$1" --out "$W/rel" >/dev/null 2>&1
  cosign sign-blob --yes --key "$W/$2.key" --tlog-upload=false --bundle "$W/rel/possessio-stack-$1.tar.gz.sigstore.json" \
    "$W/rel/possessio-stack-$1.tar.gz" >/dev/null 2>&1
}
mk 0.9.0 canal; mk 0.9.1 canal; mk 0.9.2 canal 500; mk 0.9.3 outra; mk 0.9.4 canal; mk 0.9.5 canal 500
printf 'x' >>"$W/rel/possessio-stack-0.9.4.tar.gz"   # adulterado depois de assinado
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=127.0.0.1 \
  -addext subjectAltName=IP:127.0.0.1 -keyout "$W/tls.key" -out "$W/tls.crt" >/dev/null 2>&1
export CURL_CA_BUNDLE="$W/tls.crt"

# GitHub simulado: /o/r/releases/latest redireciona para /o/r/releases/tag/<tag>; downloads em /releases/download/.
mkdir -p "$W/srv"
cat >"$W/srv/gh.py" <<'PY'
import http.server, ssl, sys, os
W, port = sys.argv[1], int(sys.argv[2])
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_HEAD(self): self.do_GET(body=False)
    def do_GET(self, body=True):
        p = self.path
        if p == "/o/r/releases/latest":
            tag = open(os.path.join(W, "latest")).read().strip()
            self.send_response(302); self.send_header("Location", "https://127.0.0.1:%d/o/r/releases/tag/%s" % (port, tag)); self.end_headers(); return
        pre = "/o/r/releases/download/"
        if p.startswith(pre):
            parts = p[len(pre):].split("/")
            f = os.path.join(W, "rel", os.path.basename(parts[-1]))
            if len(parts) == 2 and os.path.isfile(f):
                b = open(f, "rb").read()
                self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers()
                if body: self.wfile.write(b)
                return
        self.send_response(404); self.end_headers()
s = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(os.path.join(W, "tls.crt"), os.path.join(W, "tls.key"))
s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()
PY
python3 -I "$W/srv/gh.py" "$W" "$GH" & pids+=($!)

# "Pilha" de cada versão: responde /healthz com o código do release.env da versão e o número da versão.
cat >"$W/srv/app.py" <<'PY'
import http.server, sys
port, code, ver = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        b = ver.encode(); self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
http.server.HTTPServer.allow_reuse_address = True
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
PY
cat >"$W/runner.sh" <<EOF
#!/bin/sh
# runner up <dir>: derruba a versão em pé e sobe a do diretório (no lugar do start.sh).
[ "\$1" = up ] || exit 0
[ -f "$W/app.pid" ] && kill "\$(cat "$W/app.pid")" 2>/dev/null && sleep 0.3
code=\$(sed -n 's/^POSSESSIO_ENSAIO_SAUDE=//p' "\$2/release.env"); ver=\$(sed -n 's/^POSSESSIO_VERSION=//p' "\$2/release.env")
python3 -I "$W/srv/app.py" "$APP" "\${code:-200}" "\$ver" >/dev/null 2>&1 &
echo \$! >"$W/app.pid"; sleep 0.5
EOF
chmod +x "$W/runner.sh"

# Instalação da versão N como o comando de entrada deixa: /opt/possessio/0.9.0 com o digest conferido e o link current.
INST="$W/opt"; UPD="$W/upd"; mkdir -p "$INST/0.9.0" "$UPD"; chmod 0700 "$UPD"
tar -xzf "$W/rel/possessio-stack-0.9.0.tar.gz" -C "$INST/0.9.0" --strip-components=1
d0="sha256:$(sha256sum "$W/rel/possessio-stack-0.9.0.tar.gz" | cut -d' ' -f1)"; echo "$d0" >"$INST/0.9.0/.release-digest"
ln -s 0.9.0 "$INST/current"
"$W/runner.sh" up "$INST/0.9.0"
export POSSESSIO_UPDATE_ENV=/dev/null POSSESSIO_HOST_ENV=/dev/null POSSESSIO_INSTALL_ROOT="$INST" POSSESSIO_UPDATE_DIR="$UPD"
export POSSESSIO_UPDATE_REPO="https://127.0.0.1:$GH/o/r" POSSESSIO_UPDATE_KEY="$W/canal.pub" POSSESSIO_UPDATE_RUNNER="$W/runner.sh"
U="$INST/current/deploy/container/update.sh"   # o update.sh da versão em execução, como no systemd

# Guarda real (possessio-ops run), rodadas de 1 s, degrau de 4 s e observação de 6 s.
(cd "$repo/go" && go build -o "$W/possessio-ops" ./cmd/possessio-ops)
mkdir -p "$W/data" "$W/state"
# Capacidade do ensaio: cotas de MiB para caber em qualquer máquina (a guarda adia o canário sem espaço: BK-OP03).
sed -e 's/^quota_\([a-z]*\)=.*/quota_\1=16/' -e 's/^images_mib=.*/images_mib=16/' -e 's/^disk_reserve_mib=.*/disk_reserve_mib=16/' \
  -e 's/^host_mem_reserve_mib=.*/host_mem_reserve_mib=64/' -e 's/^cpu_min_cores=.*/cpu_min_cores=1/' -e 's/^cpu_canary_extra_cores=.*/cpu_canary_extra_cores=0/' \
  -e 's/^minret_trail=.*/minret_trail=1/' "$repo/deploy/hardening/capacity.conf" >"$W/capacity.conf"
cat >"$W/ops.json" <<EOF
{"host_name":"ensaio","data_dir":"$W/data","capacity_conf":"$W/capacity.conf",
 "compose":["$repo/deploy/hardening/compose/compose.production.yaml"],"kinds":{},"state_dir":"$W/state","interval":"1s",
 "probes":[{"name":"app","role":"app","side":"stable","url":"http://127.0.0.1:$APP/healthz"}],
 "thresholds":{"latency_p99_warn_ms":500,"latency_p99_crit_ms":2000},
 "update":{"dir":"$UPD","switch_dir":"$UPD/switch","current":{"version":"0.9.0","digest":"$d0"},
           "stage_min":"4s","observe":"6s","strategy":"in-place"}}
EOF
# A janela de sondas da guarda fica na memória: reiniciar a guarda zera as amostras (o estado da troca fica em $UPD).
start_ops() { "$W/possessio-ops" run -config "$W/ops.json" >>"$W/ops.log" 2>&1 & OPS=$!; pids+=("$OPS"); }
start_ops
# Executor: o path do systemd dispara update.sh exec quando aparece pedido; aqui, um laço de 1 s.
(while :; do "$INST/current/deploy/container/update.sh" exec >>"$W/exec.log" 2>&1 || true; sleep 1; done) & pids+=($!)
sleep 2

phase() { sed -n 's/^  "phase": "\(.*\)",*$/\1/p' "$UPD/state.json" 2>/dev/null; }
cur() { python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["current"]["version"])' "$UPD/state.json" 2>/dev/null; }
app() { curl -s "http://127.0.0.1:$APP/healthz" || true; }
wait_for() { # wait_for <segundos> <comando...>
  local n=$1; shift
  for _ in $(seq "$n"); do "$@" && return 0; sleep 1; done; return 1
}
is_stable() { [ "$(cur)" = "$1" ] && [ "$(phase)" = idle ] && grep -q '"stable"' "$UPD/state.json"; }

echo "== 1. N -> N+1 sozinho (0.9.0 -> 0.9.1)"
echo v0.9.1 >"$W/latest"
out=$("$U" fetch 2>&1) && echo "$out" | grep -q 'assinatura de 0.9.1 conferida' && ok "busca achou v0.9.1 e conferiu a assinatura" || bad "busca: $out"
wait_for 30 is_stable 0.9.1 && ok "guarda trocou, observou e declarou 0.9.1 estável" || bad "estado: $(cat "$UPD/state.json")"
[ "$(app)" = 0.9.1 ] && ok "a pilha em pé responde 0.9.1" || bad "app responde $(app)"
[ "$(readlink "$INST/current")" = 0.9.1 ] && ok "link current -> 0.9.1" || bad "current -> $(readlink "$INST/current")"
# A versão posta pelo update.sh a partir do tar do bundle.sh traz o que o start.sh lê por $bundle (a v0.1.26 perdia
# deploy/sql na cópia e não subia).
miss="" n=0
while read -r p; do
  n=$((n + 1)); [ -e "$INST/current/$p" ] || miss="$miss $p"
done < <(grep -ohE "[\$]bundle/deploy/[A-Za-z0-9_./-]+" "$repo/deploy/hardening/compose/start.sh" | sed -e "s|^[\$]bundle/||" -e 's/[.]*$//' | sort -u)
[ "$n" -ge 3 ] && [ -z "$miss" ] && [ -f "$INST/current/deploy/sql/gate-read-side.sql" ] && ok "0.9.1 em current traz o que o start.sh lê ($n caminhos, com o SQL)" || bad "fora de current:$miss ($n)"
U="$INST/current/deploy/container/update.sh"

echo "== 2. assinatura de outra chave (v0.9.3)"
echo v0.9.3 >"$W/latest"
out=$("$U" fetch 2>&1) && bad "aceitou: $out" || { echo "$out" | grep -q 'ASSINATURA INVÁLIDA' && ok "recusada: ASSINATURA INVÁLIDA" || bad "erro inesperado: $out"; }
[ ! -e "$INST/0.9.3" ] && [ ! -e "$UPD/offer.json" ] && ok "nada guardado e nenhuma oferta à guarda" || bad "sobrou 0.9.3 ou oferta"

echo "== 3. pacote adulterado depois de assinado (v0.9.4)"
echo v0.9.4 >"$W/latest"
out=$("$U" fetch 2>&1) && bad "aceitou: $out" || { echo "$out" | grep -q 'ASSINATURA INVÁLIDA' && ok "recusado: ASSINATURA INVÁLIDA" || bad "erro inesperado: $out"; }
[ ! -e "$INST/0.9.4" ] && ok "nada guardado" || bad "sobrou 0.9.4"

echo "== 4. versão que quebra a saúde volta sozinha (v0.9.2)"
# Guarda reiniciada: menos de 20 amostras (MinSamples) quando a 0.9.2 começa a responder 500, então quem decide
# são as 3 sondas seguidas que falham (DownAfter), e o motivo é sempre "fora do ar".
kill "$OPS" 2>/dev/null; wait "$OPS" 2>/dev/null || true; start_ops; sleep 2
echo v0.9.2 >"$W/latest"
out=$("$U" fetch 2>&1) && ok "busca conferiu e ofereceu 0.9.2" || bad "busca: $out"
wait_for 30 grep -q '"version": "0.9.2"' "$UPD/bad.json" && ok "0.9.2 marcada ruim em bad.json" || bad "bad.json: $(cat "$UPD/bad.json" 2>/dev/null)"
wait_for 10 test "$(app)" = 0.9.1 && ok "a pilha voltou para 0.9.1" || bad "app responde $(app)"
[ "$(cur)" = 0.9.1 ] && [ "$(phase)" = idle ] && ok "guarda em 0.9.1, ociosa" || bad "estado: $(cat "$UPD/state.json")"
[ "$(readlink "$INST/current")" = 0.9.1 ] && ok "link current -> 0.9.1" || bad "current -> $(readlink "$INST/current")"
grep -q 'aplicação protegida fora do ar' "$UPD/bad.json" && ok "motivo registrado: aplicação protegida fora do ar" || bad "motivo: $(cat "$UPD/bad.json")"

echo "== 5. a mesma versão ruim oferecida de novo"
d2="sha256:$(sha256sum "$W/rel/possessio-stack-0.9.2.tar.gz" | cut -d' ' -f1)"
printf '{"version":"0.9.2","digest":"%s"}\n' "$d2" >"$UPD/offer.json"
wait_for 10 grep -q 'marcada como ruim' "$W/state/ops-status.json" && ok "guarda recusou: versão marcada como ruim" || bad "status: $(grep -o '"events".*' "$W/state/ops-status.json" | head -c 600)"
[ "$(app)" = 0.9.1 ] && ok "a pilha seguiu em 0.9.1" || bad "app responde $(app)"

echo "== 4b. com a janela cheia, a taxa de erro decide (v0.9.5)"
# Com 20 amostras boas ou mais, a primeira sonda que falha já passa do limite de +2 pontos: o motivo é sempre a taxa.
samples() { python3 -I -c 'import json,sys;print(max([p.get("samples",0) for p in (json.load(open(sys.argv[1])).get("probes") or [{}])]))' "$W/state/ops-status.json" 2>/dev/null || echo 0; }
full() { [ "$(samples)" -ge 22 ]; }  # reavaliada a cada volta do wait_for
wait_for 60 full && ok "janela com $(samples) amostras boas" || bad "amostras: $(samples)"
echo v0.9.5 >"$W/latest"
out=$("$U" fetch 2>&1) && ok "busca conferiu e ofereceu 0.9.5" || bad "busca: $out"
wait_for 30 grep -q '"version": "0.9.5"' "$UPD/bad.json" && ok "0.9.5 marcada ruim em bad.json" || bad "bad.json: $(cat "$UPD/bad.json" 2>/dev/null)"
wait_for 10 test "$(app)" = 0.9.1 && ok "a pilha voltou para 0.9.1" || bad "app responde $(app)"
python3 -I -c 'import json,sys;b=[x for x in json.load(open(sys.argv[1])) if x["version"]=="0.9.5"];sys.exit(0 if b and b[0]["reason"]=="taxa de erro subiu" else 1)' "$UPD/bad.json" \
  && ok "motivo registrado: taxa de erro subiu" || bad "motivo 0.9.5: $(cat "$UPD/bad.json")"

echo "== 6. versão mais velha no canal (v0.9.0)"
echo v0.9.0 >"$W/latest"
out=$("$U" fetch 2>&1) && echo "$out" | grep -q 'nada novo' && ok "nada oferecido (antidowngrade na busca)" || bad "busca: $out"

echo "== 7. o ops.json que o instalador gera, no possessio-ops de verdade (BK-OP55..OP57)"
kill "$OPS" 2>/dev/null; wait "$OPS" 2>/dev/null || true
mkdir -p "$W/etc" "$W/st"; printf 'POSSESSIO_APPS=1\nPOSSESSIO_APP_1_HOST=app.example.com\n' >"$W/etc/apps.env"
# gerado sem a guarda e, depois, com ela acrescentada; só as pastas mudam, para caber no ensaio
"$repo/deploy/container/update.sh" ops-config "$W/etc/ops.json" >/dev/null && ! grep -q '"update"' "$W/etc/ops.json" && ok "sem a guarda por padrão" || bad "ops-config"
gen() { sed -e "s|/srv/possessio|$W/data|g" -e "s|/opt/possessio/current/deploy|$repo/deploy|g" -e "s|/opt/possessio/current|$INST/current|g" -e "s|/var/lib/possessio/ops|$W/st7|g" "$W/etc/ops.json" >"$W/ops7.json"; }
st7() { python3 -I -c "import json,sys; d=json.load(open(sys.argv[1])); print(($1))" "$W/st/ops-status.json" 2>&1; }
gen; mkdir -p "$W/data/waf-log"; echo '{"ts":"2020-01-01T00:00:00Z"}' >"$W/data/waf-log/waf.log"
"$W/possessio-ops" once -config "$W/ops7.json" -status-dir "$W/st" >"$W/ops7.log" 2>&1 || true
[ "$(st7 "d['version'], 'update' in d, [k['measure_only'] for k in d['storage']['kinds']], len(d['probes'])")" = "('0.9.1', False, [True, True, True, True, True], 1)" ] \
  && ok "aceito e medido: versão em execução, cinco tipos só medidos, uma sonda" || bad "status: $(cat "$W/st/ops-status.json" "$W/ops7.log" 2>&1 | head -c 900)"
"$repo/deploy/container/update.sh" ops-config --update "$W/etc/ops.json" >/dev/null; gen
"$W/possessio-ops" once -config "$W/ops7.json" -status-dir "$W/st" >"$W/ops7.log" 2>&1 || true
[ "$(st7 "d['update']['current']['version']")" = 0.9.1 ] && ok "com a guarda acrescentada, idem" || bad "guarda: $(cat "$W/ops7.log")"

echo "== $pass ok, $fail falhas (registros em $W)"
[ "$fail" -eq 0 ]
