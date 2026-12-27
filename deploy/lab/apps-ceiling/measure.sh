#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Custo por aplicação na borda (BK-CD92): para cada N, gera um apps.env de N aplicações, roda o apps.sh render num
# Linux (busybox: sh, awk, sed e grep sem GNU), confere com envoy --mode validate e sobe o Envoy fixado da produção
# com a configuração gerada, medindo o tempo até o laço principal e a memória do contêiner. Não mede o gate nem o WAF
# em execução, nem tráfego: só o que cresce com o número de aplicações na borda. Rode da raiz do repositório, com um
# Docker de no máximo 2 CPUs que monte o repositório (por exemplo
# colima start apps-teto --cpus 2 --memory 4 --mount "$(pwd):w"):
#
#   sh deploy/lab/apps-ceiling/measure.sh [N ...]        # padrão: 1 10 50 100 128
#
# Saída: uma linha por N em deploy/lab/apps-ceiling/results/<UTC>.txt e na tela.
set -eu
ROOT=$(pwd)
[ -f "$ROOT/deploy/container/apps.sh" ] || { echo "rode da raiz do repositório" >&2; exit 2; }
# Só numa VM própria, nunca no Docker de uma máquina de trabalho: a medida sobe contêineres e baixa imagens, e a
# máquina pode estar ocupada com outra fila. Vale uma de duas:
#  - VM dedicada (Linux com /etc/possessio-lab-medicao, escrito por quem criou a VM só para isto), com o Docker local
#    dela (/var/run/docker.sock, sem DOCKER_HOST);
#  - o perfil colima apps-teto: o contexto em uso aponta para o soquete do perfil e o daemon é a VM do colima.
PROFILE=${APPS_CEILING_PROFILE:-apps-teto}
MARK=/etc/possessio-lab-medicao
ctx=$(docker context show 2>/dev/null || true)
ep=${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}' "$ctx" 2>/dev/null || true)}
if [ "$(uname -s)" = Linux ] && [ -s "$MARK" ]; then
  case "$ep" in
    unix:///var/run/docker.sock|unix:///run/docker.sock) where="VM dedicada ($(head -1 "$MARK"))" ;;
    *) echo "recusado: VM dedicada ($MARK), mas o Docker em uso (${ep:-sem endereço}) não é o local dela" >&2; exit 2 ;;
  esac
else
  case "$ep" in
    */.colima/"$PROFILE"/docker.sock|*/colima/"$PROFILE"/docker.sock) ;;
    *) echo "recusado: o Docker em uso (contexto ${ctx:-?}, ${ep:-sem endereço}) não é a VM colima $PROFILE nem uma VM dedicada com $MARK. Rode: colima start $PROFILE --cpus 2 --memory 4 --mount \"\$(pwd):w\" && docker context use colima-$PROFILE" >&2; exit 2 ;;
  esac
  name=$(docker info --format '{{.Name}}' 2>/dev/null || true)
  case "$name" in
    *colima*) ;;  # colima-<perfil> (ou lima-colima-<perfil>, conforme a versão)
    *) echo "recusado: o daemon do contexto colima-$PROFILE responde como \"${name:-sem resposta}\", não como a VM colima $PROFILE" >&2; exit 2 ;;
  esac
  where="colima $PROFILE"
fi
ENVOY_IMAGE=${ENVOY_IMAGE:-$(sed -n 's/^ *image: \(envoyproxy\/envoy:[^ ]*\)$/\1/p' "$ROOT/deploy/hardening/compose/compose.production.yaml" | head -1)}
SHELL_IMAGE=${SHELL_IMAGE:-busybox:1.37}
# Pasta de trabalho dentro do repositório: a VM do Docker (colima, Docker Desktop) precisa enxergá-la, e a pasta
# temporária do macOS fica fora do que ela monta. O Envoy roda como outro usuário: tudo legível por todos.
W=$(mktemp -d "$ROOT/deploy/lab/apps-ceiling/.work.XXXXXX")
chmod 0755 "$W"
trap 'docker rm -f apps-ceiling-envoy >/dev/null 2>&1 || true; rm -rf "$W"' EXIT
OUT="$ROOT/deploy/lab/apps-ceiling/results/$(date -u +%Y%m%dT%H%M%SZ).txt"
[ $# -gt 0 ] || set -- 1 10 50 100 128

gen() { # gen N: N aplicações em enforce, sem relay (cada relay é um contêiner à parte, fora desta medida)
  echo "POSSESSIO_APPS=$1"
  i=1
  while [ "$i" -le "$1" ]; do
    printf 'POSSESSIO_APP_%d_NAME=app%d\nPOSSESSIO_APP_%d_HOST=app%d.example.com\nPOSSESSIO_APP_%d_UPSTREAM=http://10.0.%d.%d:8080\nPOSSESSIO_APP_%d_PREFIX=/\nPOSSESSIO_APP_%d_MODE=enforce\nPOSSESSIO_APP_%d_RELAY=off\n' \
      "$i" "$i" "$i" "$i" "$i" $((i / 200)) $((i % 200 + 1)) "$i" "$i" "$i"
    i=$((i + 1))
  done
}

# Certificados de teste (só para o Envoy ler os arquivos que a configuração cita).
mkdir -p "$W/tls" "$W/runtime"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=apps-ceiling.example.com \
  -keyout "$W/tls/edge.key" -out "$W/tls/edge.crt" 2>/dev/null
for f in device-ca ca; do cp "$W/tls/edge.crt" "$W/tls/$f.crt"; done
cp "$W/tls/edge.crt" "$W/tls/envoy.crt"; cp "$W/tls/edge.key" "$W/tls/envoy.key"
chmod 0644 "$W/tls/"*

{
  echo "# apps-ceiling $(date -u +%Y-%m-%dT%H:%M:%SZ) em $where envoy=$ENVOY_IMAGE shell=$SHELL_IMAGE"
  echo "# docker: $(docker info --format '{{.NCPU}} CPU, {{.MemTotal}} B, {{.OperatingSystem}}, {{.Architecture}}' 2>/dev/null)"
  echo "# apps render_s envoy_yaml_bytes gate_json_bytes busybox_vs_host validate_s start_s envoy_mem"
} | tee "$OUT"
for n in "$@"; do
  gen "$n" >"$W/a$n.env"
  # tempo pelo /proc/uptime do contêiner (centésimos), que o busybox lê sem date com nanossegundos
  render=$(docker run --rm --cpus 2 -v "$ROOT/deploy:/r/deploy:ro" -v "$W:/w" "$SHELL_IMAGE" sh -c \
    "s=\$(cut -d' ' -f1 /proc/uptime); sh /r/deploy/container/apps.sh render /w/a$n.env /w/g$n.json /w/e$n.yaml >/dev/null || exit 1; e=\$(cut -d' ' -f1 /proc/uptime); awk -v s=\$s -v e=\$e 'BEGIN { printf \"%.2f\", e - s }'") \
    || { echo "render de $n aplicações falhou no $SHELL_IMAGE" >&2; exit 1; }
  # o mesmo render no sh e no awk desta máquina tem de sair igual byte a byte
  sh "$ROOT/deploy/container/apps.sh" render "$W/a$n.env" "$W/hg$n.json" "$W/he$n.yaml" >/dev/null
  if cmp -s "$W/e$n.yaml" "$W/he$n.yaml" && cmp -s "$W/g$n.json" "$W/hg$n.json"; then same=igual; else same=difere; fi
  s=$(date +%s)
  vs=$(docker run --rm --cpus 2 -v "$W/tls:/etc/possessio/tls:ro" -v "$W:/w:ro" "$ENVOY_IMAGE" --mode validate -c "/w/e$n.yaml" --log-level error 2>&1 | tail -1)
  case "$vs" in *OK*) ;; *) echo "envoy --mode validate recusou $n aplicações: $vs" >&2; exit 1 ;; esac
  validate=$(( $(date +%s) - s ))
  docker rm -f apps-ceiling-envoy >/dev/null 2>&1 || true
  docker run -d --name apps-ceiling-envoy --cpus 2 --memory 512m -v "$W/tls:/etc/possessio/tls:ro" -v "$W:/w:ro" \
    -v "$W/runtime:/etc/envoy/runtime:ro" "$ENVOY_IMAGE" -c "/w/e$n.yaml" --log-level info --disable-hot-restart >/dev/null
  i=0
  until docker logs apps-ceiling-envoy 2>&1 | grep -q 'starting main dispatch loop'; do
    i=$((i + 1)); [ "$i" -lt 600 ] || { docker logs apps-ceiling-envoy 2>&1 | tail -5 >&2; exit 1; }; sleep 0.2
  done
  # do primeiro registro do Envoy ao laço principal, pelos carimbos do próprio Envoy
  start=$(docker logs apps-ceiling-envoy 2>&1 | awk -F'[][]' '/^\[/ { split($2, a, /[ :]/); s = a[2] * 3600 + a[3] * 60 + a[4]; if (!f) { f = s } }
    /starting main dispatch loop/ { printf "%.2f", s - f; exit }')
  sleep 5
  mem=$(docker stats --no-stream --format '{{.MemUsage}}' apps-ceiling-envoy | awk '{ print $1 }')
  docker rm -f apps-ceiling-envoy >/dev/null
  echo "$n $render $(wc -c <"$W/e$n.yaml" | tr -d ' ') $(wc -c <"$W/g$n.json" | tr -d ' ') $same $validate $start $mem" | tee -a "$OUT"
done
echo "resultado em $OUT"
