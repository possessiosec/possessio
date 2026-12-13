#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Atualização automática da máquina da proteção (S-0012, S-0047 §5, operations.md §10): as duas peças entre a
# release assinada e a guarda do possessio-ops.
#
#   update.sh fetch    busca a release mais nova do canal, CONFERE A ASSINATURA (cosign keyless da identidade do CI
#                      ou chave fixada), confere o SHA256SUMS interno, guarda em /opt/possessio/<versão> e entrega a
#                      oferta à guarda (offer.json). Não troca nada: quem decide é a guarda.
#   update.sh exec     executor das trocas: lê os pedidos da guarda (request-SEQ.json), troca a pilha e responde
#                      (result-SEQ.json). Estratégia in-place (uma máquina Compose): canary troca a pilha inteira para
#                      a versão nova, rollback volta para a anterior. Cada subida passa pelo start.sh da versão, que
#                      só sobe imagem com assinatura e atestação válidas.
#   update.sh status   versão em execução, versões guardadas e pedidos pendentes.
#   update.sh ops-config [ARQ]   escreve a configuração da guarda (padrão /etc/possessio/ops.json) se ainda não existir:
#                      uma sonda por aplicação do apps.env pelo caminho real (https://<endereço público>/), estratégia
#                      in-place e a versão em execução com o digest conferido.
#
# Roda como root (timer e path do systemd gerados por install.sh --auto-update). Configuração em
# ${POSSESSIO_UPDATE_ENV:-/etc/possessio/update.env} e no host.env (identidade do assinante), só chaves conhecidas,
# sem executar os arquivos. Nada baixado é executado antes de a assinatura conferir.
set -u
if [ "$(id -u)" = 0 ] && [ -z "${POSSESSIO_HOST_ROOT:-}" ]; then PATH="/usr/local/sbin:/usr/local/bin:$PATH"; export PATH; fi

say() { printf '%s\n' "update: $*"; }
die() { printf '%s\n' "update: $*" >&2; exit 1; }

# load_env <arquivo> <regex de chaves>: exporta CHAVE=valor das linhas que casam, sem sobrescrever o ambiente.
load_env() {
  [ -f "$1" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    k=${line%%=*}; v=${line#*=}
    printf '%s\n' "$k" | grep -Eqx "$2" || { echo "update: chave ignorada em $1: $k" >&2; continue; }
    eval "[ -n \"\${$k+x}\" ]" || export "$k=$v"  # k já casou com a regex: eval só de nome válido
  done <"$1"
}
load_env "${POSSESSIO_UPDATE_ENV:-/etc/possessio/update.env}" \
  'POSSESSIO_UPDATE_(REPO|DIR|SWITCH_DIR|KEY|CHANNEL)|POSSESSIO_SIGNER_(IDENTITY|ISSUER)'
load_env "${POSSESSIO_HOST_ENV:-/etc/possessio/host.env}" 'POSSESSIO_SIGNER_(IDENTITY|ISSUER)'

REPO=${POSSESSIO_UPDATE_REPO:-https://github.com/possessiosec/possessio}
UDIR=${POSSESSIO_UPDATE_DIR:-/var/lib/possessio/update}
SDIR=${POSSESSIO_UPDATE_SWITCH_DIR:-$UDIR/switch}
KEY=${POSSESSIO_UPDATE_KEY:-}
IDENTITY=${POSSESSIO_SIGNER_IDENTITY:-^https://github\.com/possessiosec/possessio/\.github/workflows/release\.yml@refs/tags/v}
ISSUER=${POSSESSIO_SIGNER_ISSUER:-https://token.actions.githubusercontent.com}
INST=${POSSESSIO_INSTALL_ROOT:-/opt/possessio}
COSIGN_VERSION=v2.6.5

case "$REPO" in https://*) ;; *) die "POSSESSIO_UPDATE_REPO só por HTTPS: $REPO" ;; esac
REPO=${REPO%/}
for d in "$UDIR" "$SDIR" "$INST"; do
  case "$d" in /*) ;; *) die "caminho precisa ser absoluto: $d" ;; esac
  case "$d" in *..*|*' '*) die "caminho inválido: $d" ;; esac
done

is_version() { printf '%s\n' "$1" | grep -Eqx '[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}'; }
# newer A B: A > B por versão semântica numérica.
newer() {
  [ "$1" = "$2" ] && return 1
  [ "$(printf '%s\n%s\n' "$1" "$2" | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)" = "$1" ]
}
current_version() { v=$(readlink "$INST/current" 2>/dev/null) || v=""; printf '%s' "${v##*/}"; }
owner_of() { stat -c %u:%g "$1" 2>/dev/null || stat -f %u:%g "$1"; }

# put_json <dir> <nome> <conteúdo>: grava atômico, 0600, com o dono do diretório (o usuário do possessio-ops).
put_json() {
  t=$(mktemp "$1/.tmp-update.XXXXXX") || return 1
  printf '%s\n' "$3" >"$t" && chmod 0600 "$t" && chown "$(owner_of "$1")" "$t" 2>/dev/null
  mv -f "$t" "$1/$2"
}

# Trava: um fetch ou exec por vez (o timer e o path do systemd podem disparar juntos).
LOCK="$UDIR/.update.lock"
lock() {
  mkdir -p "$UDIR" || die "sem $UDIR"
  i=0
  until mkdir "$LOCK" 2>/dev/null; do
    i=$((i + 1)); [ "$i" -ge 120 ] && die "outra execução segura a trava $LOCK"
    sleep 1
  done
  trap 'rmdir "$LOCK" 2>/dev/null; [ -n "${tmp:-}" ] && rm -rf "$tmp"' EXIT INT TERM
}

fetch_url() { # fetch_url <url> <arquivo>: só HTTPS, TLS 1.2+
  case "$1" in https://*) ;; *) die "só baixo por HTTPS: $1" ;; esac
  curl -fsSL --proto =https --tlsv1.2 --max-time 300 --max-filesize 268435456 -o "$2" "$1"
}

# latest_tag: a tag da release mais nova do canal pelo redirecionamento de /releases/latest (sem API e sem token;
# o GitHub não marca rascunho nem pré-release como latest).
latest_tag() {
  loc=$(curl -fsSI --proto =https --tlsv1.2 --max-time 60 "$REPO/releases/latest" | tr -d '\r' \
    | sed -n 's/^[Ll]ocation:[[:space:]]*//p' | tail -1)
  t=${loc##*/releases/tag/}
  [ "$t" != "$loc" ] || return 1
  printf '%s' "$t"
}

need_cosign() {
  command -v cosign >/dev/null 2>&1 || die "sem cosign (install.sh apply --install-cosign)"
  cv=$(cosign version 2>/dev/null | sed -n 's/^GitVersion:[[:space:]]*//p' | head -1)
  [ "$cv" = "$COSIGN_VERSION" ] || die "cosign ${cv:-?} diferente do fixado $COSIGN_VERSION"
}

cmd_fetch() {
  lock
  cur=$(current_version)
  is_version "$cur" || die "versão em execução desconhecida ($INST/current -> ${cur:-nada})"
  tag=$(latest_tag) || die "não achei a release mais nova em $REPO"
  case "$tag" in v*) ;; *) die "tag fora do padrão vX.Y.Z: $tag" ;; esac
  v=${tag#v}
  is_version "$v" || die "tag fora do padrão vX.Y.Z: $tag"
  if ! newer "$v" "$cur"; then say "nada novo (em execução $cur, mais nova no canal $v)"; return 0; fi
  if [ -f "$INST/$v/.release-digest" ]; then say "$v já foi verificada e oferecida; a guarda decide"; return 0; fi
  need_cosign
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/possessio-update.XXXXXX")
  b="$tmp/possessio-stack-$v.tar.gz"
  say "baixando $tag de $REPO"
  fetch_url "$REPO/releases/download/$tag/possessio-stack-$v.tar.gz" "$b" || die "download do pacote $v falhou"
  fetch_url "$REPO/releases/download/$tag/possessio-stack-$v.tar.gz.sigstore.json" "$b.sigstore.json" \
    || die "download da assinatura de $v falhou"
  if [ -n "$KEY" ]; then
    [ -f "$KEY" ] || die "chave $KEY não encontrada"
    cosign verify-blob --key "$KEY" --bundle "$b.sigstore.json" --insecure-ignore-tlog=true "$b" >/dev/null 2>"$tmp/err" \
      || { cat "$tmp/err" >&2; die "ASSINATURA INVÁLIDA de $v para a chave $KEY: nada foi oferecido"; }
    say "assinatura de $v conferida pela chave fixada $KEY"
  else
    cosign verify-blob --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
      --bundle "$b.sigstore.json" "$b" >/dev/null 2>"$tmp/err" \
      || { cat "$tmp/err" >&2; die "ASSINATURA INVÁLIDA de $v: nada foi oferecido"; }
    say "assinatura de $v conferida (keyless, $IDENTITY)"
  fi
  digest="sha256:$(sha256sum "$b" | cut -d' ' -f1)"
  top=$(tar -tzf "$b" | head -1 | cut -d/ -f1)
  [ "$top" = "possessio-stack-$v" ] || die "pacote com estrutura inesperada ($top)"
  tar -tzf "$b" | grep -Eq '(^/|(^|/)\.\.(/|$))' && die "pacote com caminho absoluto ou ..: recusado"
  mkdir -p "$tmp/x"
  tar -xzf "$b" -C "$tmp/x" --strip-components=1 --no-same-owner || die "pacote ilegível"
  (cd "$tmp/x" && sha256sum -c --quiet SHA256SUMS) || die "SHA256SUMS interno de $v não confere"
  rv=$(sed -n 's/^POSSESSIO_VERSION=//p' "$tmp/x/release.env" | head -1)
  [ "$rv" = "$v" ] || die "release.env diz ${rv:-nada}, a tag diz $v: recusado"
  # Mesma cópia que install.sh apply_bundle faz, mais o digest conferido.
  dst="$INST/$v"
  rm -rf "$dst.tmp"; mkdir -p "$dst.tmp" || die "sem $dst.tmp"
  for p in deploy/hardening deploy/container tools/ci/versions.env release.env; do
    [ -e "$tmp/x/$p" ] && mkdir -p "$dst.tmp/$(dirname "$p")" && cp -R "$tmp/x/$p" "$dst.tmp/$p"
  done
  printf '%s\n' "$digest" >"$dst.tmp/.release-digest"
  chown -R 0:0 "$dst.tmp" 2>/dev/null; chmod -R go-w "$dst.tmp"
  rm -rf "$dst"; mv "$dst.tmp" "$dst" || die "não consegui guardar $dst"
  put_json "$UDIR" offer.json "{\"version\":\"$v\",\"digest\":\"$digest\"}" || die "não consegui gravar a oferta"
  say "oferta $v ($digest) entregue à guarda em $UDIR/offer.json"
}

# --------------------------------------------------------------------------------------------- executor

# runner up <dir da versão> | runner restart <dir> <serviço>. POSSESSIO_UPDATE_RUNNER (só pelo ambiente, nunca pelo
# update.env) troca o start.sh nos testes e no ensaio.
runner() {
  if [ -n "${POSSESSIO_UPDATE_RUNNER:-}" ]; then "$POSSESSIO_UPDATE_RUNNER" "$@"; return; fi
  case "$1" in
    up) POSSESSIO_RELEASE_ENV="$2/release.env" "$2/deploy/hardening/compose/start.sh" ;;
    restart) POSSESSIO_RELEASE_ENV="$2/release.env" "$2/deploy/hardening/compose/start.sh" --no-deps --force-recreate "$3" ;;
  esac
}

# relink <versão>: troca o link current de forma atômica (rename de um link novo; sem mv -T, ln -sfn).
relink() {
  ln -sfn "$1" "$INST/current.new" || return 1
  if ! mv -Tf "$INST/current.new" "$INST/current" 2>/dev/null; then rm -f "$INST/current.new"; ln -sfn "$1" "$INST/current"; fi
}

# check_release <versão> <digest>: a versão está guardada e o digest é o que o fetch conferiu.
check_release() {
  is_version "$1" || { err="versão inválida"; return 1; }
  [ -f "$INST/$1/.release-digest" ] || { err="versão $1 não está guardada em $INST"; return 1; }
  [ "$(cat "$INST/$1/.release-digest")" = "$2" ] || { err="digest de $1 não é o conferido"; return 1; }
}

# switch_to <versão>: aponta current e sobe; se falhar, volta o link e sobe a anterior.
switch_to() {
  prev=$(current_version)
  relink "$1"
  if runner up "$INST/$1" >>"$UDIR/executor.log" 2>&1; then return 0; fi
  err="a pilha $1 não subiu (veja $UDIR/executor.log)"
  if [ -n "$prev" ] && [ "$prev" != "$1" ]; then
    relink "$prev"
    runner up "$INST/$prev" >>"$UDIR/executor.log" 2>&1 || err="$err; e a volta para $prev também falhou"
  fi
  return 1
}

field() { sed -n "s/^[[:space:]]*\"$1\":[[:space:]]*\"\{0,1\}\([^\",]*\)\"\{0,1\},\{0,1\}[[:space:]]*\$/\1/p" "$2" | head -1; }

cmd_exec() {
  lock
  [ -d "$SDIR" ] || { say "sem pedidos ($SDIR não existe)"; return 0; }
  n=0
  for req in "$SDIR"/request-*.json; do
    [ -f "$req" ] || continue
    [ -L "$req" ] && { rm -f "$req"; continue; }
    [ "$(wc -c <"$req")" -le 4096 ] || { rm -f "$req"; continue; }
    seq=$(field seq "$req"); action=$(field action "$req"); v=$(field version "$req")
    digest=$(field digest "$req"); pct=$(field percent "$req"); svc=$(field service "$req")
    base=$(basename "$req" .json); [ "$base" = "request-$seq" ] || { rm -f "$req"; continue; }
    printf '%s\n' "$seq" | grep -Eqx '[0-9]{1,20}' || { rm -f "$req"; continue; }
    printf '%s\n' "$digest" | grep -Eqx 'sha256:[0-9a-f]{64}' || digest=""
    ok=false err=""
    case "$action" in
      canary)
        if check_release "$v" "$digest" && switch_to "$v"; then ok=true; fi ;;
      weight)
        # Uma máquina Compose não divide tráfego: a guarda em modo in-place só pede 100 %.
        if [ "$pct" = 100 ] && [ "$(current_version)" = "$v" ]; then ok=true
        else err="executor in-place: só 100 % da versão em execução (pedido ${pct:-?}% de $v)"; fi ;;
      promote)
        if [ "$(current_version)" = "$v" ]; then ok=true; else err="$v não é a versão em execução"; fi ;;
      rollback)
        if check_release "$v" "$digest" && switch_to "$v"; then ok=true; fi ;;
      restart)
        if printf '%s\n' "$svc" | grep -Eqx '[a-z0-9][a-z0-9_-]{0,62}' && [ "$(current_version)" = "$v" ]; then
          runner restart "$INST/$v" "$svc" >>"$UDIR/executor.log" 2>&1 && ok=true || err="restart de $svc falhou"
        else err="restart inválido"; fi ;;
      *) err="ação desconhecida" ;;
    esac
    rm -f "$req"
    if [ "$ok" = true ]; then res="{\"seq\":$seq,\"ok\":true}"
    else res="{\"seq\":$seq,\"ok\":false,\"error\":\"$(printf '%s' "$err" | tr -d '"\134' | cut -c1-300)\"}"; fi
    put_json "$SDIR" "result-$seq.json" "$res" || say "não consegui responder $seq"
    say "$action ${v:-?}: $([ "$ok" = true ] && echo ok || echo "falhou: $err")"
    n=$((n + 1))
  done
  [ "$n" -gt 0 ] || say "sem pedidos"
}

cmd_status() {
  echo "em execução: $(current_version)"
  echo "guardadas:"
  for d in "$INST"/*/; do
    v=$(basename "$d"); is_version "$v" || continue
    printf '  %s %s\n' "$v" "$(cat "$d/.release-digest" 2>/dev/null || echo '(instalação inicial)')"
  done
  for r in "$SDIR"/request-*.json; do [ -f "$r" ] && echo "pendente: $r"; done
  [ -f "$UDIR/offer.json" ] && echo "oferta aguardando a guarda: $(cat "$UDIR/offer.json")"
  return 0
}

cmd_ops_config() {
  out=${1:-/etc/possessio/ops.json}
  [ -e "$out" ] && { say "$out já existe; nada mudou"; return 0; }
  apps=${POSSESSIO_APPS_FILE:-$(dirname "$out")/apps.env}
  cur=$(current_version)
  is_version "$cur" || cur=0.0.0
  dg=$(cat "$INST/$cur/.release-digest" 2>/dev/null) || dg=""
  printf '%s\n' "$dg" | grep -Eqx 'sha256:[0-9a-f]{64}' || dg="sha256:$(printf '%064d' 0)"
  probes="" i=0
  if [ -f "$apps" ]; then
    hosts=$(sed -n 's/^POSSESSIO_APP_[0-9]\{1,3\}_HOST=\([A-Za-z0-9.-]\{1,253\}\)$/\1/p' "$apps")
    for h in $hosts; do  # só [A-Za-z0-9.-]: sem espaço nem glob
      i=$((i + 1))
      probes="$probes${probes:+,}{\"name\":\"app-$i\",\"role\":\"app\",\"side\":\"stable\",\"url\":\"https://$h/\"}"
    done
  fi
  [ "$i" -gt 0 ] || say "aviso: nenhuma aplicação em $apps; a guarda não terá sonda e não vai notar uma versão quebrada"
  b=/opt/possessio/current/deploy/hardening  # o link current acompanha cada troca de versão
  mkdir -p "$(dirname "$out")"
  t=$(mktemp "$(dirname "$out")/.ops.XXXXXX") || return 1
  cat >"$t" <<EOF
{
  "host_name": "$(hostname 2>/dev/null | tr -cd 'A-Za-z0-9.-' | cut -c1-64)",
  "data_dir": "/srv/possessio",
  "capacity_conf": "$b/capacity.conf",
  "compose": ["$b/compose/compose.production.yaml"],
  "kinds": {},
  "state_dir": "/var/lib/possessio/ops",
  "interval": "1m",
  "probes": [$probes],
  "thresholds": {"latency_p99_warn_ms": 500, "latency_p99_crit_ms": 2000},
  "update": {
    "dir": "$UDIR",
    "switch_dir": "$SDIR",
    "current": {"version": "$cur", "digest": "$dg"},
    "stage_min": "30m",
    "observe": "48h",
    "strategy": "in-place"
  }
}
EOF
  chmod 0644 "$t" && mv -f "$t" "$out" && say "configuração da guarda em $out ($i sonda(s), versão $cur)"
}

case "${1:-}" in
  fetch) cmd_fetch ;;
  ops-config) shift; cmd_ops_config "$@" ;;
  exec) cmd_exec ;;
  status) cmd_status ;;
  -h|--help|"") sed -n '5,22p' "$0" | sed 's/^# \{0,1\}//'; [ -n "${1:-}" ] ;;
  *) die "comando desconhecido: $1 (fetch, exec, status ou ops-config)" ;;
esac
