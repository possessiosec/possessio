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
#   update.sh ops-config [--update] [ARQ]   configuração do possessio-ops (padrão /etc/possessio/ops.json), chamado pelo
#                      units.sh: uma sonda por aplicação do apps.env e onde está cada tipo de dado; com --update, a
#                      guarda, em estratégia in-place e com a versão em execução. Num arquivo que já existe só refresca
#                      o que ele mesmo escreveu.
#
# Roda como root (timer e path do systemd gerados por units.sh auto-update). Configuração em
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
hv() { sed -n "s/^$1=//p" "${POSSESSIO_HOST_ENV:-/etc/possessio/host.env}" 2>/dev/null | tail -1; }
CONFIG=${POSSESSIO_CONFIG_DIR:-$(hv POSSESSIO_CONFIG_DIR)}; CONFIG=${CONFIG:-/etc/possessio}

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

# behind <versão em execução>: ela foi instalada à mão, e a guarda, parada, ainda responde por uma mais antiga (BK-OP123).
behind() {
  st="$UDIR/state.json"; [ -f "$st" ] && [ -f "$INST/$1/.release-digest" ] || return 1
  known=$(sed -n '/^  "current": {/,/^  }/s/^ *"version": "\([^"]*\)".*/\1/p' "$st" | head -1)
  is_version "$known" && newer "$1" "$known" && [ "$(field phase "$st")" = idle ] && ! grep -q '^  "asked": {' "$st"
}

cmd_fetch() {
  lock
  cur=$(current_version)
  is_version "$cur" || die "versão em execução desconhecida ($INST/current -> ${cur:-nada})"
  tag=$(latest_tag) || die "não achei a release mais nova em $REPO"
  case "$tag" in v*) ;; *) die "tag fora do padrão vX.Y.Z: $tag" ;; esac
  v=${tag#v}
  is_version "$v" || die "tag fora do padrão vX.Y.Z: $tag"
  if ! newer "$v" "$cur"; then
    behind "$cur" || { say "nada novo (em execução $cur, mais nova no canal $v)"; return 0; }
    v=$cur
  fi
  if [ -f "$INST/$v/.release-digest" ]; then
    # Já conferida e guardada. Sem oferta pendente, com a guarda parada e sem a marca de ruim, a oferta se perdeu ou foi
    # recusada porque outra atualização estava em curso: é feita de novo (BK-OP122).
    digest=$(cat "$INST/$v/.release-digest"); ph=$(field phase "$UDIR/state.json" 2>/dev/null)
    if [ -e "$UDIR/offer.json" ] || [ "${ph:-idle}" != idle ] || ! printf '%s\n' "$digest" | grep -Eqx 'sha256:[0-9a-f]{64}' \
      || grep -qsF -e "\"version\": \"$v\"" -e "\"digest\": \"$digest\"" "$UDIR/bad.json"; then
      say "$v já foi verificada e oferecida; a guarda decide"; return 0
    fi
    put_json "$UDIR" offer.json "{\"version\":\"$v\",\"digest\":\"$digest\"}" || die "não consegui gravar a oferta"
    say "$v estava guardada sem oferta: oferecida de novo ($digest)"; return 0
  fi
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
  for p in deploy/hardening deploy/container deploy/sql tools/ci/versions.env release.env bin remote-support; do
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

# declares <versão> <serviço>: algum compose da versão, ou o dos relays, declara o serviço.
declares() {
  cat "$INST/$1/deploy/hardening/compose/"*.yaml "$CONFIG/compose.relay.yaml" 2>/dev/null \
    | awk -v s="  $2:" '/^[a-z]/ {f = ($0 ~ /^services:/)} f && index($0, s) == 1 {r = 1} END {exit !r}'
}

# drop_orphans <versão que saiu> <versão que ficou> (BK-OP60): o up da anterior não derruba o que só a nova tinha. Sai o
# contêiner que a nova criou (rótulo do Compose com o caminho dela) de serviço que a anterior não declara; os dados ficam.
# Não é --remove-orphans: o projeto se chama "compose", o nome da pasta, e a opção levaria os contêineres de outra pilha
# do servidor que use o mesmo nome.
drop_orphans() {
  [ -n "$1" ] && [ "$1" != "$2" ] && declares "$2" gate || return 0
  eng=docker; [ "$(hv POSSESSIO_RUNTIME)" = podman ] && eng=podman
  command -v "$eng" >/dev/null 2>&1 || return 0
  dh=$(hv DOCKER_HOST); case "$dh" in unix://*) [ "$eng" = podman ] || export DOCKER_HOST="$dh" ;; esac
  for id in $("$eng" ps -aq --filter label=com.docker.compose.service 2>/dev/null); do
    l=$("$eng" inspect -f '{{index .Config.Labels "com.docker.compose.service"}} {{index .Config.Labels "com.docker.compose.project.config_files"}}' "$id" 2>/dev/null) || continue
    s=${l%% *}
    case "${l#* }" in "$INST/$1/deploy/hardening/compose/"*) ;; *) continue ;; esac
    printf '%s\n' "$s" | grep -Eqx '[a-z0-9][a-z0-9_-]{0,62}' || continue
    declares "$2" "$s" && continue
    "$eng" stop -t 30 "$id" >/dev/null 2>&1
    if "$eng" rm -f "$id" >/dev/null 2>&1; then say "$s parado e removido: a versão $2 não tem esse serviço"
    else say "AVISO, $s é da versão $1 e continua no ar: não consegui remover o contêiner $id"; fi
  done
}

# support_bridge <versão> (BK-RSUP20): a ponte do suporte remoto roda no host, fora da pilha. Só a já instalada é trocada,
# pelo instalador da versão, que confere a assinatura do pacote. Falhou: a ponte de antes fica, e a troca da pilha vale.
support_bridge() {
  [ -x "${POSSESSIO_SUPPORT_SBIN:-/usr/local/sbin}/possessio-support-bridge" ] || return 0
  bv=$1 bi="$INST/$1/remote-support/possessio-remote-support-install.sh"
  if ! grep -q -- '--upgrade)' "$bi" 2>/dev/null; then say "AVISO, a versão $bv não traz como atualizar a ponte do suporte remoto: ela fica como está"; return 0; fi
  if [ -n "$KEY" ]; then set -- --key "$KEY"; else set -- --identity "$IDENTITY" --issuer "$ISSUER"; fi
  if out=$(sh "$bi" --upgrade "$@" 2>&1); then say "suporte remoto: $(printf '%s\n' "$out" | tail -1)"
  else say "AVISO, a ponte do suporte remoto não foi atualizada para $bv: $(printf '%s\n' "$out" | tail -1)"; fi
}

# switch_to <versão> [rollback]: aponta current e sobe; se falhar, volta o link e sobe a anterior.
switch_to() {
  prev=$(current_version)
  relink "$1"
  if runner up "$INST/$1" >>"$UDIR/executor.log" 2>&1; then
    [ "${2:-}" != rollback ] || drop_orphans "$prev" "$1"
    support_bridge "$1"
    return 0
  fi
  err="a pilha $1 não subiu (veja $UDIR/executor.log)"
  if [ -n "$prev" ] && [ "$prev" != "$1" ]; then
    relink "$prev"
    if runner up "$INST/$prev" >>"$UDIR/executor.log" 2>&1; then drop_orphans "$1" "$prev"
    else err="$err; e a volta para $prev também falhou"; fi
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
        if check_release "$v" "$digest" && switch_to "$v" rollback; then ok=true; fi ;;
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
  # Solta a trava antes de esperar, e o trap com ela: na saída ele soltaria a de quem a pegou nesse meio tempo.
  trap - EXIT INT TERM; rmdir "$LOCK" 2>/dev/null
  settle
}

# settle (BK-OP113): espera a guarda ler as respostas. A unidade do systemd dispara enquanto a pasta das trocas não está
# vazia: sair antes a faria disparar de novo na hora, várias vezes por segundo, até o systemd parar de atender e o
# pedido seguinte, que pode ser o da volta, ficar sem executor. Pedido novo encerra a espera. Com a guarda parada a
# resposta fica, e a unidade roda uma vez a cada 10 s.
settle() {
  i=0 left=1
  while [ "$i" -lt "${POSSESSIO_UPDATE_SETTLE:-20}" ]; do
    for f in "$SDIR"/request-*.json; do [ ! -e "$f" ] || return 0; done
    left=""; for f in "$SDIR"/* "$SDIR"/.[!.]*; do [ ! -e "$f" ] || left=1; done
    [ -n "$left" ] || break
    i=$((i + 1)); sleep 0.5
  done
  # A versão nova trouxe outra guarda, e o units.sh não a reiniciou no meio do pedido (BK-OP58). Respondido e lido, ela
  # entra: senão a versão nova seria observada pela guarda da anterior até a próxima partida.
  O=${POSSESSIO_OPS_DIR:-/var/lib/possessio/ops}
  [ -z "$left" ] && [ -e "$O/.restart" ] || return 0
  sleep 1 # a guarda grava o estado logo depois de ler a resposta
  for f in "$SDIR"/request-*.json; do [ ! -e "$f" ] || return 0; done
  systemctl restart --no-block possessio-ops.service && rm -f "$O/.restart" && say "guarda reiniciada na versão em uso"
  return 0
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

# ops_probes: uma sonda por aplicação do apps.env, com o nome dela. Com o visitante chegando direto, vai à borda deste
# host, pelo certificado dela, sem depender do DNS nem de o servidor alcançar o próprio IP público. Atrás de CDN ou
# proxy a borda recusa quem não vem deles, e a sonda faz o caminho público. 401 e 403 com o corpo JSON do gate são a
# recusa dele a quem não traz prova: borda e gate de pé; outra recusa conta como fora do ar (BK-OP57).
ops_probes() {
  probes="" i=0
  [ -f "$apps" ] || return 0
  cip=$(sed -n 's/^POSSESSIO_EDGE_CLIENT_IP=//p' "$apps" | tail -1)
  pki=$(sed -n 's/^POSSESSIO_PKI_DIR=//p' "$(dirname "$apps")/host.env" 2>/dev/null | tail -1)
  case "$pki" in ""|[!/]*|*[!A-Za-z0-9._/-]*|*..*) pki=/etc/possessio/pki ;; esac
  hosts=$(sed -n 's/^POSSESSIO_APP_[0-9]\{1,3\}_HOST=\([A-Za-z0-9.-]\{1,253\}\)$/\1/p' "$apps")
  for h in $hosts; do  # só [A-Za-z0-9.-]: sem espaço nem glob
    i=$((i + 1))
    case "${cip:-direct}" in
      direct) via="\"url\":\"https://$h:8443/\",\"connect\":\"127.0.0.1:8443\",\"ca\":\"$pki/envoy/edge.crt\"" ;;
      *) via="\"url\":\"https://$h/\"" ;;
    esac
    probes="$probes${probes:+,}{\"name\":\"app-$i\",\"role\":\"app\",\"side\":\"stable\",$via,\"accept_refusal\":true}"
  done
}

# ops_kinds DIR: onde a instalação padrão guarda cada tipo de dado, sob a pasta de dados do Compose. Só medidos: cada um
# já gira pelo logrotate ou pelo próprio serviço, e o agente não tem escrita neles.
ops_kinds() {
  printf '{"trail":{"dir":"%s/telemetry/audit"},"waf":{"dir":"%s/waf-log"},"logs":{"dir":"%s/gate-log"},"history":{"dir":"%s/history/trail"},"collector":{"dir":"%s/collector"}}' "$1" "$1" "$1" "$1" "$1"
}
OPS_NEW="  \"measure_only\": true,
  \"release_env\": \"/opt/possessio/current/release.env\","

ops_update() { # a seção da guarda, no fim do objeto
  cur=$(current_version)
  is_version "$cur" || cur=0.0.0
  dg=$(cat "$INST/$cur/.release-digest" 2>/dev/null) || dg=""
  printf '%s\n' "$dg" | grep -Eqx 'sha256:[0-9a-f]{64}' || dg="sha256:$(printf '%064d' 0)"
  cat <<EOF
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
}

# ops-config [--update] [ARQ]: cria o ops.json, ou refresca nele só as linhas que esta função escreveu (sondas e tipos de
# dado) e acrescenta a guarda quando a atualização automática é ligada depois. O resto é do operador.
cmd_ops_config() {
  guard=""; [ "${1:-}" != --update ] || { guard=1; shift; }
  out=${1:-/etc/possessio/ops.json}
  apps=${POSSESSIO_APPS_FILE:-$(dirname "$out")/apps.env}
  # Pasta de dados como o start.sh e o Compose: o ambiente, depois o host.env ao lado; só caminho absoluto limpo, que
  # entra no JSON sem escape.
  data=${POSSESSIO_DATA_DIR:-$(sed -n 's/^POSSESSIO_DATA_DIR=//p' "${POSSESSIO_HOST_ENV:-$(dirname "$out")/host.env}" 2>/dev/null | tail -1)}
  data=${data:-/srv/possessio}
  case "$data" in /*[!A-Za-z0-9._/-]*|[!/]*|*..*) die "POSSESSIO_DATA_DIR inválido: $data" ;; esac
  OPS_KINDS=$(ops_kinds "$data")
  ops_probes
  b=/opt/possessio/current/deploy/hardening  # o link current acompanha cada troca de versão
  mkdir -p "$(dirname "$out")"
  t=$(mktemp "$(dirname "$out")/.ops.XXXXXX") || return 1
  if [ ! -e "$out" ]; then
    {
      cat <<EOF
{
  "host_name": "$(hostname 2>/dev/null | tr -cd 'A-Za-z0-9.-' | cut -c1-64 | grep . || echo possessio)",
  "data_dir": "$data",
  "capacity_conf": "$b/capacity.conf",
  "compose": ["$b/compose/compose.production.yaml"],
  "kinds": $OPS_KINDS,
$OPS_NEW
  "state_dir": "/var/lib/possessio/ops",
  "interval": "1m",
  "probes": [$probes],
  "thresholds": {"latency_p99_warn_ms": 500, "latency_p99_crit_ms": 2000}${guard:+,}
EOF
      if [ -n "$guard" ]; then ops_update; else echo "}"; fi
    } >"$t"
  else
    # Linha de sondas escrita aqui: só entradas app-N. Uma sonda do operador, em qualquer forma, fica.
    KINDS=$OPS_KINDS NEW=$OPS_NEW PROBES=$probes awk '
      $0 == "  \"kinds\": {}," { print "  \"kinds\": " ENVIRON["KINDS"] ","; print ENVIRON["NEW"]; next }
      /^  "probes": \[.*\],$/ {
        l = $0; gsub(/\{"name":"app-[0-9]+","role":"app","side":"stable","url":"https:[^"]*"(,"connect":"127\.0\.0\.1:8443","ca":"[^"]*")?(,"accept_refusal":true)?\},?/, "", l)
        if (l == "  \"probes\": [],") { print "  \"probes\": [" ENVIRON["PROBES"] "],"; next }
      }
      { print }' "$out" >"$t" || { rm -f "$t"; return 1; }
    if [ -n "$guard" ] && ! grep -q '"update" *:' "$t"; then
      if [ "$(tail -1 "$t")" = "}" ]; then
        { sed '$d' "$t" | sed '$s/[[:space:]]*$/,/'; ops_update; } >"$t.g" && mv -f "$t.g" "$t"
      else
        rm -f "$t"; die "$out não termina numa linha com \"}\": acrescente a seção update à mão (deploy/hardening/ops/ops.example.json)"
      fi
    fi
    if cmp -s "$t" "$out"; then rm -f "$t"; return 0; fi
  fi
  [ "$i" -gt 0 ] || say "aviso: nenhuma aplicação em $apps; o agente ainda não tem sonda e não vai notar uma aplicação fora do ar"
  chmod 0644 "$t" && mv -f "$t" "$out" && say "configuração do possessio-ops em $out ($i sonda(s))"
}

case "${1:-}" in
  fetch) cmd_fetch ;;
  ops-config) shift; cmd_ops_config "$@" ;;
  exec) cmd_exec ;;
  status) cmd_status ;;
  -h|--help|"") sed -n '5,22p' "$0" | sed 's/^# \{0,1\}//'; [ -n "${1:-}" ] ;;
  *) die "comando desconhecido: $1 (fetch, exec, status ou ops-config)" ;;
esac
