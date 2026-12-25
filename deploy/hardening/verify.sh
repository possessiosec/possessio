#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# BK-H22: verifica assinatura (cosign verify) e atestações (cosign verify-attestation) de IMAGENS antes de rodar.
# Chamado por compose/start.sh: imagem não verificada não sobe. Falha fechada: sem política, sem digest ou sem
# identidade configurada é recusa.
#
#   deploy/hardening/verify.sh [--policy ARQ] imagem@sha256:... [...]
#   deploy/hardening/verify.sh [--policy ARQ] --compose compose.yaml   # imagens do `docker compose config`
#   deploy/hardening/verify.sh --list-policy
#
# Política (deploy/hardening/trust-policy.txt), primeira linha cujo prefixo casa com a referência normalizada:
#   <prefixo> keyless <emissor OIDC|@suite> <regex da identidade|@suite> <atestações separadas por vírgula|->
#   <prefixo> digest-pinned        # fixada por digest, sem assinatura do fornecedor (exceção explícita, BK-H23)
#   <prefixo> key-offline <chave pública> <atestações|->   # S-0040: rede isolada ou laboratório, chave fixada, sem
#                                                           # log de transparência (registry local, sem Rekor)
# @suite vem de POSSESSIO_SIGNER_ISSUER e POSSESSIO_SIGNER_IDENTITY (a identidade do CI que roda sign.sh).
set -u
. "$(dirname "$0")/lib/common.sh"

policy="$HARDENING_DIR/trust-policy.txt"
compose=""
list=0
refs=()
while [ $# -gt 0 ]; do
  case "$1" in
    --policy) policy=${2:-}; shift ;;
    --compose) compose=${2:-}; shift ;;
    --list-policy) list=1 ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) refs+=("$1") ;;
  esac
  shift
done
[ -f "$policy" ] || { h_err "recusado: política $policy não encontrada"; exit 1; }

if [ "$list" = 1 ]; then
  grep -v '^[[:space:]]*#' "$policy" | grep -v '^[[:space:]]*$'
  exit 0
fi

if [ -n "$compose" ]; then
  while IFS= read -r r; do
    [ -n "$r" ] && refs+=("$r")
  done <<EOF
$(docker compose -f "$compose" config --images 2>/dev/null)
EOF
fi
[ ${#refs[@]} -gt 0 ] || { h_err "recusado: nenhuma imagem para verificar"; exit 1; }

cosign=""
need_cosign() {
  [ -n "$cosign" ] && return 0
  cosign=$(h_tool cosign) || { h_err "recusado: cosign ausente"; return 1; }
  h_check_version "$cosign" COSIGN_VERSION version
}

# policy_for <ref normalizada>: imprime a linha da política.
policy_for() {
  local line prefix
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*|' '*'#'*) continue ;; esac
    prefix=${line%%[[:space:]]*}
    case "$1" in "$prefix"*) printf '%s\n' "$line"; return 0 ;; esac
  done <"$policy"
  return 1
}

# keyless <comando do cosign e argumentos>: a assinatura precisa estar no log de transparência e ter a hora provada por
# terceiro. O log antigo dá a hora na própria entrada; o novo não dá, e quem assina junta o carimbo de uma autoridade de
# tempo, que o cosign só confere com --use-signed-timestamps. Com a opção ele deixa de aceitar a hora do log antigo, por
# isso são duas tentativas. Identidade, emissor e log são exigidos nas duas; sem nenhuma das horas, as duas recusam.
keyless() {
  local v=$1; shift
  "$cosign" "$v" "$@" >/dev/null 2>"${TMPDIR:-/tmp}/verify.$$" && return 0
  grep -qiE 'authentication required|UNAUTHORIZED|denied: ' "${TMPDIR:-/tmp}/verify.$$" && return 1
  "$cosign" "$v" --use-signed-timestamps "$@" >/dev/null 2>>"${TMPDIR:-/tmp}/verify.$$"
}

bad=0
for ref in "${refs[@]}"; do
  if ! h_has_digest "$ref"; then
    echo "recusado: $ref sem digest (BK-H21)"
    bad=$((bad + 1))
    continue
  fi
  norm=$(h_normalize "$ref")
  if ! line=$(policy_for "$norm"); then
    echo "recusado: $ref sem política em $policy"
    bad=$((bad + 1))
    continue
  fi
  # shellcheck disable=SC2086
  set -- $line
  mode=${2:-}
  case "$mode" in
    digest-pinned)
      echo "ok: $ref fixada por digest (sem assinatura do fornecedor; exceção da política)"
      continue ;;
    keyless) ;;
    key-offline)
      kf=${3:-}; attest=${4:--}
      if [ -z "$kf" ] || [ ! -f "$kf" ]; then echo "recusado: $ref exige a chave pública $kf"; bad=$((bad + 1)); continue; fi
      need_cosign || exit 1
      if ! "$cosign" verify --key "$kf" --insecure-ignore-tlog=true "$ref" >/dev/null 2>"${TMPDIR:-/tmp}/verify.$"; then
        echo "recusado: $ref sem assinatura válida da chave $kf: $(tail -1 "${TMPDIR:-/tmp}/verify.$")"
        bad=$((bad + 1)); rm -f "${TMPDIR:-/tmp}/verify.$"; continue
      fi
      ok=1
      if [ "$attest" != - ]; then
        for t in $(printf '%s' "$attest" | tr ',' ' '); do
          "$cosign" verify-attestation --type "$t" --key "$kf" --insecure-ignore-tlog=true "$ref" >/dev/null 2>&1 \
            || { echo "recusado: $ref sem atestação $t da chave $kf"; ok=0; }
        done
      fi
      rm -f "${TMPDIR:-/tmp}/verify.$"
      if [ "$ok" = 1 ]; then echo "ok: $ref assinada pela chave $kf (sem log de transparência)"; else bad=$((bad + 1)); fi
      continue ;;
    *) echo "recusado: modo '$mode' desconhecido para $1"; bad=$((bad + 1)); continue ;;
  esac
  issuer=${3:-}
  identity=${4:-}
  attest=${5:--}
  [ "$issuer" = @suite ] && issuer=${POSSESSIO_SIGNER_ISSUER:-}
  [ "$identity" = @suite ] && identity=${POSSESSIO_SIGNER_IDENTITY:-}
  if [ -z "$issuer" ] || [ -z "$identity" ]; then
    echo "recusado: $ref exige POSSESSIO_SIGNER_ISSUER e POSSESSIO_SIGNER_IDENTITY (identidade do CI)"
    bad=$((bad + 1))
    continue
  fi
  need_cosign || exit 1
  if ! keyless verify --certificate-identity-regexp "$identity" --certificate-oidc-issuer "$issuer" "$ref"; then
    if grep -qiE 'authentication required|UNAUTHORIZED|denied: ' "${TMPDIR:-/tmp}/verify.$$"; then
      echo "recusado: $ref: o registro exige login, a imagem não é pública (a release precisa publicar as imagens abertas)"
    else
      echo "recusado: $ref sem assinatura válida de $identity: $(tail -1 "${TMPDIR:-/tmp}/verify.$$")"
    fi
    bad=$((bad + 1))
    rm -f "${TMPDIR:-/tmp}/verify.$$"
    continue
  fi
  ok=1
  if [ "$attest" != - ]; then
    for t in $(printf '%s' "$attest" | tr ',' ' '); do
      if ! keyless verify-attestation --type "$t" --certificate-identity-regexp "$identity" --certificate-oidc-issuer "$issuer" "$ref"; then
        echo "recusado: $ref sem atestação $t válida: $(tail -1 "${TMPDIR:-/tmp}/verify.$$")"
        ok=0
      fi
    done
  fi
  rm -f "${TMPDIR:-/tmp}/verify.$$"
  if [ "$ok" = 1 ]; then echo "ok: $ref assinada por $identity"; else bad=$((bad + 1)); fi
done

if [ "$bad" -gt 0 ]; then
  echo "verify: $bad imagem(ns) recusada(s) (BK-H22)"
  exit 1
fi
echo "verify: ok, ${#refs[@]} imagem(ns)"
