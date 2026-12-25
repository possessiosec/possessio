#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# BK-EX72: prova de uma troca de componente com as imagens de verdade, antes de alguém propor a troca. Roda depois do
# patch do possessio-advisory aplicado na árvore. Precisa de docker. Bash 3.2.
#
#   deploy/hardening/component-swap.sh COMPONENTE LOCK_ANTIGO [LOCK_NOVO]
#
# LOCK_ANTIGO é o images.lock de antes da troca (git show HEAD:deploy/hardening/images.lock). O que se confere:
#   toda imagem    a nova existe em toda plataforma que a antiga tinha, e o programa abre na nossa configuração fechada
#   redis, envoy   a prova em TLS mútuo com o Redis, o PostgreSQL e o gate de verdade (test/mtls.test.sh)
#   postgres       a mesma prova, e a imagem nova abre os dados gravados pela antiga, e a antiga abre de volta (rollback)
#   tetragon       o pacote confere com o SHA-256 novo e tem só os caminhos que o base-install.sh aceita
# Sai 0 se a troca pode ser proposta, 1 se não. Só mexe nos contêineres e volumes que cria (possessio-swap-*).
set -u
. "$(dirname "$0")/lib/common.sh"

[ $# -ge 2 ] || { h_err "uso: component-swap.sh COMPONENTE LOCK_ANTIGO [LOCK_NOVO]"; exit 2; }
comp=$1 old_lock=$2 new_lock=${3:-$HARDENING_DIR/images.lock}
[ -f "$old_lock" ] && [ -f "$new_lock" ] || { h_err "recusado: lock não encontrado"; exit 2; }
tmp=$(mktemp -d "${TMPDIR:-/tmp}/possessio-swap.XXXXXX") || exit 1
id="possessio-swap-$$"
cleanup() {
  docker rm -f "$id-db" "$id-run" >/dev/null 2>&1
  docker volume rm "$id-data" >/dev/null 2>&1
  rm -rf "$tmp"
}
trap cleanup EXIT
fails=0
ok() { printf '  ok    %s\n' "$1"; }
bad() { printf '  FALHA %s\n' "$1"; fails=$((fails + 1)); [ -z "${2:-}" ] || printf '%s\n' "$2" | sed 's/^/        /'; }

ref() { awk -v n="$2" '$1 == n && NF == 4 { print $2 ":" $3 "@" $4 }' "$1"; }
tag() { awk -v n="$1" '$1 == n && NF == 4 { print $3 }' "$new_lock"; }

platforms() { # as plataformas do índice da imagem; vazio quando é um manifesto só
  docker buildx imagetools inspect "$1" --format '{{range .Manifest.Manifests}}{{if .Platform}}{{.Platform.OS}}/{{.Platform.Architecture}}{{"\n"}}{{end}}{{end}}' 2>/dev/null \
    | grep -v unknown | sort -u
}

# O programa abre sem rede, sem escrita, sem capacidade e sem root, e diz a versão da tag quando a tag é uma versão.
opens() { # opens <nome> <ref> <entrypoint> [args...]
  local n=$1 r=$2 e=$3 out rc v cap=NET_BIND_SERVICE
  shift 3
  # O binário do Vault traz a capacidade IPC_LOCK no arquivo e o do step-ca, a NET_BIND_SERVICE: sem ela no teto do
  # contêiner o kernel recusa abrir. As outras imagens não ganham nada com o NET_BIND_SERVICE sem root.
  [ "$n" = vault ] && cap=IPC_LOCK
  out=$(docker run --rm --name "$id-run" --network none --read-only --cap-drop ALL --cap-add "$cap" \
    --security-opt no-new-privileges:true -u 65532:65532 --tmpfs /tmp --entrypoint "$e" "$r" "$@" 2>&1); rc=$?
  v=$(tag "$n" | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
  if [ "$rc" != 0 ]; then bad "$n: abre na configuração fechada" "$(printf '%s' "$out" | tail -5)"; return; fi
  case "$out" in *"$v"*) ok "$n: abre e diz a versão ${v:-(tag sem versão)}" ;; *) bad "$n: a imagem não diz a versão $v da tag" "$out" ;; esac
}

image() { # as conferências de toda imagem
  local n=$1 o w p missing=""
  o=$(ref "$old_lock" "$n") w=$(ref "$new_lock" "$n")
  [ -n "$o" ] && [ -n "$w" ] || { bad "$n: linha nos dois locks"; return; }
  if [ "$o" = "$w" ]; then ok "$n: sem mudança"; return; fi
  docker pull -q "$w" >/dev/null 2>"$tmp/pull" || { bad "$n: a imagem nova existe no registry" "$(cat "$tmp/pull")"; return; }
  platforms "$o" >"$tmp/po"; platforms "$w" >"$tmp/pw"
  while IFS= read -r p; do grep -qxF "$p" "$tmp/pw" || missing="$missing $p"; done <"$tmp/po"
  # Só amd64 e arm64 são suportadas; perder outra arquitetura não impede a troca.
  case " $missing " in *" linux/amd64 "*|*" linux/arm64 "*) bad "$n: a imagem nova perdeu plataforma:$missing"; return ;; esac
  ok "$n: mesma cobertura de plataformas ($(tr '\n' ' ' <"$tmp/pw"))"
  case "$n" in
    envoy|envoy-lab) opens "$n" "$w" envoy --version ;;
    keycloak) opens "$n" "$w" /opt/keycloak/bin/kc.sh --version ;;
    vault) opens "$n" "$w" vault version ;;
    spire-server) opens "$n" "$w" /opt/spire/bin/spire-server --version ;;
    spire-agent) opens "$n" "$w" /opt/spire/bin/spire-agent --version ;;
    spiffe-helper) opens "$n" "$w" /spiffe-helper -version ;;
    step-ca) opens "$n" "$w" step-ca version ;;
    golang|go) opens "$n" "$w" go version ;;
    jre|jdk|distroless-java|jdk17-builder) opens "$n" "$w" java -version ;;
    redis) opens "$n" "$w" redis-server --version ;;
    postgres) opens "$n" "$w" postgres --version ;;
    *) ok "$n: sem programa próprio para abrir" ;;
  esac
}

mutual_tls() { # a prova que já existe, sobre o lock da árvore
  if [ "$new_lock" != "$HARDENING_DIR/images.lock" ]; then ok "prova em TLS mútuo: só com o lock da árvore"; return; fi
  if POSSESSIO_HARDENING_DOCKER=1 bash "$HARDENING_DIR/test/mtls.test.sh" >"$tmp/mtls" 2>&1; then ok "prova em TLS mútuo com o gate (mtls.test.sh)"
  else bad "prova em TLS mútuo com o gate (mtls.test.sh)" "$(grep -A8 FALHA "$tmp/mtls" | head -40)"; fi
}

db_start() {
  docker rm -f "$id-db" >/dev/null 2>&1
  docker run -d --name "$id-db" --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true -u 70:70 \
    -v "$id-data:/var/lib/postgresql/data" --tmpfs /var/run/postgresql:uid=70,gid=70 --tmpfs /tmp:uid=70,gid=70 \
    -e PGDATA=/var/lib/postgresql/data/pgdata -e PGHOST=/var/run/postgresql -e POSTGRES_DB=possessio -e POSTGRES_PASSWORD=swap-test \
    "$1" >/dev/null 2>"$tmp/run" || { cat "$tmp/run" >>"$tmp/db"; return 1; }
  local i=0
  while [ "$i" -lt 60 ]; do
    # O processo 1 é o servidor de verdade só depois da criação inicial, que sobe outro só no socket.
    if docker exec "$id-db" sh -c 'grep -aq ^postgres /proc/1/cmdline' 2>/dev/null && sql 'select 1' >/dev/null 2>&1; then return 0; fi
    [ "$(docker inspect -f '{{.State.Running}}' "$id-db" 2>/dev/null)" = true ] || break
    i=$((i + 1)); sleep 1
  done
  docker logs "$id-db" >"$tmp/db" 2>&1
  return 1
}
sql() { docker exec "$id-db" psql -h /var/run/postgresql -U postgres -d possessio -Atqc "$1"; }
db_stop() { docker stop -t 30 "$id-db" >/dev/null 2>&1; }

postgres_data() { # PostgreSQL: os dados de quem já está instalado valem mais que a versão nova
  local o w
  o=$(ref "$old_lock" postgres) w=$(ref "$new_lock" postgres)
  [ "$o" != "$w" ] || return 0
  docker volume create "$id-data" >/dev/null || { bad "volume de teste"; return; }
  docker run --rm -u 0:0 -v "$id-data:/d" --entrypoint chown "$o" 70:70 /d 2>"$tmp/db" || { bad "dono do volume de teste" "$(cat "$tmp/db")"; return; }
  db_start "$o" || { bad "postgres antigo sobe" "$(tail -5 "$tmp/db")"; return; }
  sql "create table t(id int primary key, v text); insert into t select g, md5(g::text) from generate_series(1,20000) g; create index on t(v)" >/dev/null \
    || { bad "grava com a imagem antiga"; return; }
  local want got
  want=$(sql "select count(*), md5(string_agg(v, '' order by id)) from t")
  db_stop
  if ! db_start "$w"; then
    bad "postgres novo abre os dados do antigo (versão maior nova pede migração, não troca de imagem)" "$(tail -5 "$tmp/db")"
    return
  fi
  got=$(sql "select count(*), md5(string_agg(v, '' order by id)) from t")
  [ "$got" = "$want" ] && ok "postgres novo abre e lê os dados do antigo" || bad "postgres novo leu outra coisa" "$got"
  # Regra de ordenação diferente (ICU, glibc) corrompe índice de texto em silêncio.
  got=$(sql "select count(*) from pg_database where datcollversion is distinct from pg_database_collation_actual_version(oid)" 2>&1)
  [ "$got" = 0 ] && ok "mesma versão da ordenação de texto" || bad "a ordenação de texto mudou de versão: os índices pedem REINDEX" "$got"
  sql "insert into t values (0, 'novo')" >/dev/null || bad "grava com a imagem nova"
  db_stop
  if db_start "$o" && [ "$(sql "select v from t where id = 0")" = novo ]; then ok "a imagem antiga abre de volta (rollback)"
  else bad "a imagem antiga não abre depois da nova: sem rollback" "$(tail -5 "$tmp/db" 2>/dev/null)"; fi
  db_stop
}

tetragon() {
  local f="$REPO_ROOT/deploy/container/base-install.sh" v arch sum got name extra
  v=$(sed -n 's/^TETRAGON_VERSION=//p' "$f")
  for arch in amd64 arm64; do
    sum=$(sed -n "s/^TETRAGON_SHA256_$(printf '%s' "$arch" | tr a-z A-Z)=//p" "$f")
    name="tetragon-v$v-$arch"
    curl -fsSL --proto =https --tlsv1.2 --retry 3 -o "$tmp/$name.tar.gz" "https://github.com/cilium/tetragon/releases/download/v$v/$name.tar.gz" \
      || { bad "baixa $name.tar.gz"; continue; }
    got=$(sha256sum "$tmp/$name.tar.gz" | cut -d' ' -f1)
    [ "$got" = "$sum" ] || { bad "$name: SHA-256 (fixado $sum, recebido $got)"; continue; }
    tar -tzf "$tmp/$name.tar.gz" >"$tmp/list"
    extra=$(awk -v n="$name" '{ ok = ($0 == n || $0 == n "/" || index($0, n "/usr/") == 1 || $0 == n "/install.sh" || $0 == n "/uninstall.sh") }
      !ok || $0 ~ /(^|\/)\.\.(\/|$)/' "$tmp/list" | head -3)
    if [ -z "$extra" ] && grep -qxF "$name/usr/local/bin/tetragon" "$tmp/list" && grep -qxF "$name/usr/local/lib/tetragon/systemd/tetragon.service" "$tmp/list"; then
      ok "$name: SHA-256 e caminhos que o base-install.sh aceita"
    else bad "$name: caminhos que o base-install.sh não aceita" "$extra"; fi
  done
}

echo "== troca de $comp"
case "$comp" in
  tetragon) tetragon ;;
  envoy) image envoy; image envoy-lab; mutual_tls ;;
  redis) image redis; mutual_tls ;;
  postgres) image postgres; postgres_data; mutual_tls ;;
  spire) image spire-server; image spire-agent ;;
  bases) for n in static jre go golang jdk distroless-static distroless-java jdk17-builder; do image "$n"; done ;;
  lab) image echo-lab ;;
  keycloak|vault|spiffe-helper|step-ca) image "$comp" ;;
  *) h_err "recusado: componente $comp desconhecido"; exit 2 ;;
esac
if [ "$fails" = 0 ]; then echo "troca de $comp: pode ser proposta"; else echo "troca de $comp: $fails falha(s); não propor"; exit 1; fi
