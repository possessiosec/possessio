#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# BK-H11, BK-H12: confere que os Compose e manifestos Kubernetes da suíte rodam endurecidos. Sem rede, sem chave.
# Rode da raiz do repositório. Saída 0 = ok, 1 = recusa.
#
#   deploy/hardening/check-runtime.sh                 # deploy/hardening/compose e deploy/hardening/k8s
#   deploy/hardening/check-runtime.sh arquivo|dir ...
#
# Compose, por serviço (âncoras `<<: *x` resolvidas): user não root, read_only: true, cap_drop com ALL, cap_add só
# NET_BIND_SERVICE, security_opt com no-new-privileges, sem seccomp/apparmor unconfined, sem privileged.
# Kubernetes (Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, CronJob): runAsNonRoot: true, sem
# runAsUser 0, readOnlyRootFilesystem: true, allowPrivilegeEscalation: false e drop ALL em todo contêiner,
# seccompProfile RuntimeDefault ou Localhost, sem privileged nem hostPID/hostNetwork/hostIPC.
# Arquivos *patch* são pedaços de overlay e ficam de fora; o resultado do kustomize pode ser passado por stdin
# (`kubectl kustomize ... | check-runtime.sh -`).
set -u
. "$(dirname "$0")/lib/common.sh"

targets=()
for a in "$@"; do
  case "$a" in
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) targets+=("$a") ;;
  esac
done
[ ${#targets[@]} -gt 0 ] || targets=("$HARDENING_DIR/compose" "$HARDENING_DIR/k8s")

TMP=$(mktemp -d "${TMPDIR:-/tmp}/check-runtime.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
bad=0
units=0

refuse() { printf 'recusado: %s: %s\n' "$1" "$2"; bad=$((bad + 1)); }

# yaml_list <arquivo> <chave>: valores de uma lista em fluxo ([a, b]) ou em bloco (- a), um por linha.
yaml_list() {
  awk -v key="$2" '
    function emit(s) { gsub("^[ \t\"\047]+|[ \t\"\047]+$", "", s); if (s != "") print s }
    {
      line = $0
      if (inlist) {
        if (match(line, /^[ \t]*-[ \t]*/)) { ind = match(line, /[^ \t]/); if (ind >= kind) { emit(substr(line, RSTART + RLENGTH)); next } }
        if (line ~ /^[ \t]*$/) next
        inlist = 0
      }
      re = "^[ \t]*" key ":[ \t]*"
      if (match(line, re)) {
        rest = substr(line, RLENGTH + 1); sub(/[ \t]+#.*$/, "", rest)
        if (rest ~ /^\[/) { gsub(/^\[|\][ \t]*$/, "", rest); n = split(rest, a, ","); for (i = 1; i <= n; i++) emit(a[i]) }
        else if (rest == "") { inlist = 1; kind = match(line, /[^ \t]/) }
        else emit(rest)
      }
    }' "$1"
}

yaml_scalar() { yaml_list "$1" "$2" | head -1; }

# ---------------------------------------------------------------- Compose

# Escreve o corpo efetivo de cada serviço em $TMP/svc.N (nome na 1ª linha), com as âncoras mescladas.
split_compose() {
  awk -v out="$TMP/svc" '
    function flush() { if (svc != "") { f = out "." (++count); print svc > f; print body >> f; close(f) } svc = ""; body = "" }
    /^[^ \t#][^:]*:/ {
      flush(); top = $0; sub(/:.*/, "", top); anchor = ""
      if (match($0, /&[A-Za-z0-9_-]+/)) { anchor = substr($0, RSTART + 1, RLENGTH - 1); anchors[anchor] = "" }
      next
    }
    anchor != "" && /^[ \t]/ { anchors[anchor] = anchors[anchor] $0 "\n"; next }
    top == "services" && /^  [^ \t#][^:]*:/ { flush(); svc = $0; sub(/^  /, "", svc); sub(/:.*/, "", svc); next }
    top == "services" && svc != "" {
      if (match($0, /<<:[ \t]*\*[A-Za-z0-9_-]+/)) { a = $0; sub(/.*\*/, "", a); sub(/[ \t].*/, "", a); body = body anchors[a] }
      body = body $0 "\n"
    }
    END { flush() }' "$1"
}

# edge_profiles <componente>: "<seccomp>.json <apparmor>" da borda (BK-EX32), vazio para o resto.
edge_profiles() {
  case "$1" in
    envoy) echo "envoy.json possessio-envoy" ;;
    waf|possessio-waf) echo "possessio-waf.json possessio-waf" ;;
  esac
}

check_service() {
  local where=$1 f=$2 name=${3:-} user uid opt caps comp prof sc aa
  user=$(yaml_scalar "$f" user)
  uid=${user%%:*}
  if [ -z "$user" ]; then
    refuse "$where" "sem user: (contêiner rodaria como root da imagem)"
  elif [ "$uid" = 0 ] || [ "$uid" = root ]; then
    refuse "$where" "user $user roda como root"
  fi
  [ "$(yaml_scalar "$f" read_only)" = true ] || refuse "$where" "sem read_only: true (raiz gravável)"
  [ "$(yaml_scalar "$f" privileged)" = true ] && refuse "$where" "privileged: true"
  if ! yaml_list "$f" cap_drop | grep -qx ALL; then refuse "$where" "cap_drop sem ALL (capabilities)"; fi
  caps=$(yaml_list "$f" cap_add | grep -vx NET_BIND_SERVICE | tr '\n' ' ')
  [ -n "$caps" ] && refuse "$where" "cap_add além de NET_BIND_SERVICE: $caps"
  # security_opt efetivo: a lista do serviço substitui a da âncora (merge do Compose), não soma.
  # ${VAR:-padrão} vale pelo padrão: o arquivo entregue precisa estar endurecido sem host.env (S-0040, BK-CD25).
  opt=$(awk -v pre="services|$name|security_opt|#" 'index($0, pre) == 1 { sub(/^[^=]*=/, ""); print }' "$TMP/flat.compose" \
    | sed -E 's/\$\{[A-Za-z_][A-Za-z0-9_]*:-([^}]*)\}/\1/g')
  printf '%s\n' "$opt" | grep -Eqx 'no-new-privileges(:true|=true)?' || refuse "$where" "security_opt sem no-new-privileges:true"
  printf '%s\n' "$opt" | grep -Eqi '^seccomp[:=]unconfined$' && refuse "$where" "seccomp unconfined"
  printf '%s\n' "$opt" | grep -Eqi '^apparmor[:=]unconfined$' && refuse "$where" "apparmor unconfined"
  # BK-EX32: borda com perfis próprios (deploy/hardening/seccomp e apparmor), não o genérico.
  comp=$(awk -v k="services|$name|labels|possessio.component=" 'index($0, k) == 1 { print substr($0, length(k) + 1); exit }' "$TMP/flat.compose")
  prof=$(edge_profiles "${comp:-$name}")
  if [ -n "$prof" ]; then
    sc=${prof% *}; aa=${prof#* }
    printf '%s\n' "$opt" | grep -Eq "^seccomp[:=].*/$sc\$" || refuse "$where" "borda sem seccomp=.../$sc (BK-EX32)"
    printf '%s\n' "$opt" | grep -Eqx "apparmor[:=]$aa" || refuse "$where" "borda sem apparmor=$aa (BK-EX32)"
  fi
  return 0
}

check_compose() {
  local f=$1 s name
  rm -f "$TMP"/svc.*
  split_compose "$f"
  awk -f "$HARDENING_DIR/lib/yamlflat.awk" "$f" >"$TMP/flat.compose"
  grep -q '^!parse=' "$TMP/flat.compose" && refuse "$f" "YAML não reconhecido: $(grep -m1 '^!parse=' "$TMP/flat.compose")"
  for s in "$TMP"/svc.*; do
    [ -f "$s" ] || continue
    name=$(head -1 "$s")
    units=$((units + 1))
    tail -n +2 "$s" >"$s.body"
    check_service "$f: serviço $name" "$s.body" "$name"
  done
}

# ---------------------------------------------------------------- Kubernetes

check_k8s_doc() {
  local where=$1 f=$2 kind n comp prof
  kind=$(sed -n 's/^kind:[[:space:]]*//p' "$f" | head -1 | tr -d '"\r')
  case "$kind" in
    Pod|Deployment|StatefulSet|DaemonSet|ReplicaSet|Job|CronJob) ;;
    *) return 0 ;;
  esac
  where="$where ($kind $(awk '/^metadata:/{m=1;next} m && /^[ \t]+name:/{sub(/.*name:[ \t]*/,""); print; exit}' "$f"))"
  units=$((units + 1))
  n=$(grep -Ec '^[[:space:]]*(-[[:space:]]+)?image:' "$f")
  grep -Eq 'runAsNonRoot:[[:space:]]*true' "$f" || refuse "$where" "sem runAsNonRoot: true (root)"
  grep -Eq 'runAsNonRoot:[[:space:]]*false' "$f" && refuse "$where" "runAsNonRoot: false (root)"
  grep -Eq 'runAsUser:[[:space:]]*0[[:space:]]*$' "$f" && refuse "$where" "runAsUser: 0 (root)"
  [ "$(grep -Ec 'readOnlyRootFilesystem:[[:space:]]*true' "$f")" -ge "$n" ] || refuse "$where" "readOnlyRootFilesystem: true ausente em algum contêiner"
  grep -Eq 'readOnlyRootFilesystem:[[:space:]]*false' "$f" && refuse "$where" "readOnlyRootFilesystem: false"
  [ "$(grep -Ec 'allowPrivilegeEscalation:[[:space:]]*false' "$f")" -ge "$n" ] || refuse "$where" "allowPrivilegeEscalation: false ausente em algum contêiner"
  grep -Eq 'allowPrivilegeEscalation:[[:space:]]*true' "$f" && refuse "$where" "allowPrivilegeEscalation: true"
  [ "$(awk '
      /drop:/ { if ($0 ~ /ALL/) { c++; flag = 0 } else flag = 1; next }
      flag && /^[ \t]*-[ \t]*"?ALL"?[ \t]*$/ { c++; flag = 0; next }
      flag && /^[ \t]*-/ { next }
      { flag = 0 }
      END { print c + 0 }' "$f")" -ge "$n" ] || refuse "$where" "capabilities sem drop ALL em algum contêiner"
  grep -Eq 'privileged:[[:space:]]*true' "$f" && refuse "$where" "privileged: true"
  grep -Eq 'host(PID|Network|IPC):[[:space:]]*true' "$f" && refuse "$where" "hostPID/hostNetwork/hostIPC"
  if ! awk '/seccompProfile:/{s=1;next} s && /type:/{ if ($0 ~ /RuntimeDefault|Localhost/) ok=1; s=0 } END{exit !ok}' "$f"; then
    refuse "$where" "sem seccompProfile RuntimeDefault ou Localhost"
  fi
  grep -Eq 'type:[[:space:]]*Unconfined' "$f" && refuse "$where" "seccomp/apparmor Unconfined"
  # BK-EX32: pod de borda só com os perfis Localhost próprios, no pod e em qualquer contêiner que sobrescreva.
  comp=$(grep -Eo 'possessio\.component:[[:space:]]*[a-z-]+' "$f" | head -1 | sed 's/.*:[[:space:]]*//')
  prof=$(edge_profiles "$comp")
  if [ -n "$prof" ]; then
    grep -Eq "localhostProfile:[[:space:]]*\"?possessio/${prof% *}\"?[[:space:]]*$" "$f" \
      || refuse "$where" "borda sem seccompProfile Localhost possessio/${prof% *} (BK-EX32)"
    grep -Eq "localhostProfile:[[:space:]]*\"?${prof#* }\"?[[:space:]]*$" "$f" \
      || refuse "$where" "borda sem appArmorProfile Localhost ${prof#* } (BK-EX32)"
    grep -Eq 'type:[[:space:]]*RuntimeDefault' "$f" && refuse "$where" "borda com perfil RuntimeDefault; use Localhost possessio/${prof% *} e ${prof#* } (BK-EX32)"
  fi
  return 0
}

check_k8s() {
  local f=$1 d
  rm -f "$TMP"/doc.*
  awk -v out="$TMP/doc" 'BEGIN { n = 1 } /^---/ { n++; next } { print > (out "." n) }' "$f"
  for d in "$TMP"/doc.*; do
    [ -f "$d" ] && check_k8s_doc "$f" "$d"
  done
}

check_file() {
  case "$1" in *patch*) return 0 ;; esac
  case "$1" in *.yaml|*.yml|-) ;; *) return 0 ;; esac
  if grep -q '^services:' "$1"; then
    check_compose "$1"
  elif grep -q '^kind:' "$1"; then
    check_k8s "$1"
  fi
}

for t in "${targets[@]}"; do
  if [ "$t" = - ]; then
    cat >"$TMP/stdin.yaml"
    check_file "$TMP/stdin.yaml"
  elif [ -d "$t" ]; then
    while IFS= read -r f; do
      [ -n "$f" ] && check_file "$f"
    done <<EOF
$(find "$t" -type f \( -name '*.yaml' -o -name '*.yml' \) ! -path "$t/*test/fixtures/*" | sort)
EOF
  elif [ -f "$t" ]; then
    check_file "$t"
  else
    refuse "$t" "não encontrado"
  fi
done

if [ "$bad" -gt 0 ]; then
  echo "check-runtime: $bad recusa(s) em $units unidade(s) (BK-H11, BK-H12)"
  exit 1
fi
echo "check-runtime: ok, $units unidade(s) endurecida(s)"
