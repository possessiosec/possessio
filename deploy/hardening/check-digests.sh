#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# BK-H21: recusa referência de imagem só por tag em Dockerfiles (FROM, com ARG resolvido), Compose e Kubernetes.
# Sem rede, sem chave. Rode da raiz do repositório. Saída 0 = ok, 1 = recusa.
#
#   deploy/hardening/check-digests.sh                    # tudo em deploy/hardening (fora fixtures de teste)
#   deploy/hardening/check-digests.sh arquivo|dir ...
#   deploy/hardening/check-digests.sh --refs lista.txt   # uma referência por linha (docker compose config --images)
#   --release                                            # recusa também o digest zerado de espaço reservado
#
# Aceito: image@sha256:<64 hex>, FROM scratch, FROM <estágio anterior>, ${VAR:?msg} (resolvida e conferida de novo
# no start, compose/start.sh). Recusado: tag sem digest, ${VAR:-padrão} com padrão por tag, ARG não declarado.
set -u
. "$(dirname "$0")/lib/common.sh"

release=0
refs_file=""
targets=()
while [ $# -gt 0 ]; do
  case "$1" in
    --release) release=1 ;;
    --refs) refs_file=${2:-}; shift ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) targets+=("$1") ;;
  esac
  shift
done

bad=0
checked=0

refuse() { # arquivo:linha ref motivo
  printf 'recusado: %s: %s (%s)\n' "$1" "$2" "$3"
  bad=$((bad + 1))
}

# check_ref <onde> <ref>: 0 aceita, 1 recusa (e imprime).
check_ref() {
  local where=$1 ref=$2 inner def
  checked=$((checked + 1))
  case "$ref" in
    scratch) return 0 ;;
    '${'*'}')
      inner=${ref#'${'}
      inner=${inner%'}'}
      case "$inner" in
        *':?'*|*'?'*) return 0 ;;
        *':-'*) def=${inner#*:-}; check_ref "$where" "$def"; return $? ;;
        *'-'*) def=${inner#*-}; check_ref "$where" "$def"; return $? ;;
        *) refuse "$where" "$ref" "variável sem padrão nem ':?' obrigatório"; return 1 ;;
      esac ;;
    *'$'*) refuse "$where" "$ref" "interpolação não resolvida"; return 1 ;;
  esac
  if ! h_has_digest "$ref"; then
    refuse "$where" "$ref" "só tag, sem @sha256 digest"
    return 1
  fi
  if [ "$release" = 1 ] && [ "${ref##*@}" = "$ZERO_DIGEST" ]; then
    refuse "$where" "$ref" "digest zerado de espaço reservado; resolva com pin-digests.sh"
    return 1
  fi
  return 0
}

check_dockerfile() {
  local f=$1 n=0 line args img stages=" " argvals="" name val word skip
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n + 1))
    line=$(printf '%s' "$line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
    case "$line" in
      [Aa][Rr][Gg]\ *)
        args=${line#* }
        name=${args%%=*}
        if [ "$name" != "$args" ]; then
          val=${args#*=}
          val=${val#\"}; val=${val%\"}
          argvals="$argvals
$name=$val"
        else
          argvals="$argvals
$name="
        fi ;;
      [Ff][Rr][Oo][Mm]\ *)
        img=""
        skip=0
        for word in ${line#* }; do
          case "$word" in
            --*) continue ;;
            [Aa][Ss]) skip=1; continue ;;
          esac
          if [ "$skip" = 1 ]; then
            stages="$stages$(printf '%s' "$word" | tr 'A-Z' 'a-z') "
            break
          fi
          [ -z "$img" ] && img=$word
        done
        case "$img" in
          '${'*'}'|'$'*)
            name=${img#'$'}; name=${name#'{'}; name=${name%'}'}
            case "$name" in *:*|*-*|*'?'*) check_ref "$f:$n" "$img"; continue ;; esac
            val=$(printf '%s\n' "$argvals" | sed -n "s/^$name=//p" | tail -1)
            if ! printf '%s\n' "$argvals" | grep -q "^$name="; then
              refuse "$f:$n" "$img" "ARG $name não declarado"
              continue
            fi
            [ -n "$val" ] || { refuse "$f:$n" "$img" "ARG $name sem valor padrão"; continue; }
            check_ref "$f:$n" "$val" ;;
          *)
            case "$stages" in *" $(printf '%s' "$img" | tr 'A-Z' 'a-z') "*) continue ;; esac
            check_ref "$f:$n" "$img" ;;
        esac ;;
    esac
  done <"$f"
}

check_yaml() {
  local f=$1 hit ln val
  while IFS= read -r hit; do
    [ -n "$hit" ] || continue
    ln=${hit%%:*}
    val=$(printf '%s' "${hit#*:}" | sed -E -e 's/^[[:space:]]*(-[[:space:]]+)?image:[[:space:]]*//' -e 's/[[:space:]]+#.*$//' \
      -e 's/[[:space:]]*$//' -e "s/^[\"']//" -e "s/[\"']\$//")
    [ -n "$val" ] || continue
    case "$val" in *'*'*) continue ;; esac # padrão de política (Kyverno), não referência
    check_ref "$f:$ln" "$val"
  done <<EOF
$(grep -nE '^[[:space:]]*(-[[:space:]]+)?image:[[:space:]]*[^[:space:]]' "$f" 2>/dev/null)
EOF
}

check_file() {
  case "$1" in
    *.dockerignore) ;;
    *Dockerfile|*Dockerfile.*|*Containerfile) check_dockerfile "$1" ;;
    *.yaml|*.yml) check_yaml "$1" ;;
  esac
}

if [ -n "$refs_file" ]; then
  [ -f "$refs_file" ] || { echo "recusado: $refs_file não encontrado"; exit 1; }
  n=0
  while IFS= read -r r || [ -n "$r" ]; do
    n=$((n + 1))
    [ -n "$r" ] && check_ref "$refs_file:$n" "$r"
  done <"$refs_file"
fi

if [ ${#targets[@]} -eq 0 ] && [ -z "$refs_file" ]; then
  targets=("$HARDENING_DIR")
fi

for t in ${targets[@]+"${targets[@]}"}; do
  if [ -d "$t" ]; then
    while IFS= read -r f; do
      [ -n "$f" ] && check_file "$f"
    done <<EOF
$(find "$t" -type f \( -name '*Dockerfile*' -o -name '*.yaml' -o -name '*.yml' -o -name 'Containerfile' \) ! -path "$t/*test/fixtures/*" | sort)
EOF
  elif [ -f "$t" ]; then
    check_file "$t"
  else
    echo "recusado: $t não encontrado"
    bad=$((bad + 1))
  fi
done

if [ "$bad" -gt 0 ]; then
  echo "check-digests: $bad referência(s) recusada(s) de $checked (BK-H21)"
  exit 1
fi
echo "check-digests: ok, $checked referência(s) por digest"
