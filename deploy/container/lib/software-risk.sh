# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Aceite de risco do KMS virtual no instalador (S-0045, BK-KM03..KM05). POSIX sh. Mostra o texto inteiro do risco
# (software-kms-risk.txt, igual byte a byte a keys.RiskTitle/RiskText, conferido por teste em Go), exige a pessoa
# digitar DE ACORDO e grava o aceite no formato que go/keys lê, com quem e quando. Sem terminal, só aceita com
# POSSESSIO_ACCEPT_SOFTWARE_KEY=DE_ACORDO e POSSESSIO_RISK_BY no arquivo de respostas.
#
# Uso: . lib/ui.sh; . lib/software-risk.sh; risk_ask vault-local gate-assertion /etc/possessio/risk/software-risk.json

RISK_TEXT_FILE=${RISK_TEXT_FILE:-$(dirname "$0")/software-kms-risk.txt}

risk_sha() { { sha256sum "$1" 2>/dev/null || shasum -a 256 "$1"; } | cut -d' ' -f1; }

# risk_show: o alerta grande, com o texto inteiro.
risk_show() {
  if [ "$UI_FANCY" = 1 ]; then
    printf '\n%s' "$CR$CB" >/dev/tty
    printf '  %s\n' '##################################################################' >/dev/tty
    sed 's/^/  # /' "$RISK_TEXT_FILE" | fold -s -w "$((UI_W - 4))" >/dev/tty
    printf '\n  %s%s\n\n' '##################################################################' "$C0" >/dev/tty
  else
    sed 's/^/  ! /' "$RISK_TEXT_FILE"; echo
  fi
  ui_log "risco mostrado: $(head -1 "$RISK_TEXT_FILE") (sha256 $(risk_sha "$RISK_TEXT_FILE"))"
}

# risk_write <arquivo> <quem> <backend> <usos separados por vírgula>: grava o aceite (0644, troca atômica).
risk_write() {
  out=$1 by=$2 backend=$3 purposes=$4
  printf '%s' "$by" | grep -Eqx '[A-Za-z0-9._@+-]{1,128}' || { ui_err "quem aceita precisa ser um nome simples (letras, números, . _ @ + -)"; return 1; }
  case "$backend" in softkms|vault-local) ;; *) ui_err "backend $backend"; return 1 ;; esac
  list=""
  for p in $(printf '%s' "$purposes" | tr ',' ' '); do
    case "$p" in gate-assertion|pki-ca|sync) list="$list${list:+,}\"$p\"" ;; *) ui_err "uso $p"; return 1 ;; esac
  done
  [ -n "$list" ] || { ui_err "nenhum uso"; return 1; }
  at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  sha=$(risk_sha "$RISK_TEXT_FILE")
  dir=$(dirname "$out"); mkdir -p "$dir" && chmod 0755 "$dir"
  tmp="$out.tmp.$$"
  printf '{\n  "format": "possessio-software-key-risk/1",\n  "risk_sha256": "%s",\n  "accepted_by": "%s",\n  "accepted_at": "%s",\n  "via": "installer",\n  "purposes": [%s],\n  "backend": "%s"\n}\n' \
    "$sha" "$by" "$at" "$list" "$backend" >"$tmp" && chmod 0644 "$tmp" && mv "$tmp" "$out" || { rm -f "$tmp"; return 1; }
  ui_log "aceite de risco do KMS virtual: por $by em $at, backend $backend, usos $purposes, texto sha256 $sha, arquivo $out"
}

# risk_recorded <backend> <arquivo>: 0 quando o aceite do mesmo texto e do mesmo backend já está gravado.
risk_recorded() {
  [ -f "$2" ] && grep -q "\"risk_sha256\": \"$(risk_sha "$RISK_TEXT_FILE")\"" "$2" && grep -q "\"backend\": \"$1\"" "$2"
}

RISK_NOTTY_MSG="KMS virtual sem terminal: exige POSSESSIO_ACCEPT_SOFTWARE_KEY=DE_ACORDO e POSSESSIO_RISK_BY=<quem> no arquivo de respostas"

# risk_precheck <backend> <arquivo>: sem terminal, confere o aceite logo no começo, antes de mexer no host. A persona
# do simulador de operador só soube do DE_ACORDO pelo erro da etapa 5, minutos depois de a instalação começar.
# 0 = segue (com terminal pergunta na hora; aceite no arquivo de respostas ou já gravado); 1 = falta o aceite.
risk_precheck() {
  ui_can_ask && return 0
  risk_recorded "$1" "$2" && return 0
  [ "${POSSESSIO_ACCEPT_SOFTWARE_KEY:-}" = DE_ACORDO ] && [ -n "${POSSESSIO_RISK_BY:-}" ] && return 0
  ui_err "$RISK_NOTTY_MSG (docs/self-install.md, seção Answers file)"; return 1
}

# risk_ask <backend> <usos> <arquivo>: 0 = aceito e gravado; 1 = recusado.
risk_ask() {
  # Retomada (depois de reiniciar) ou nova rodada: aceite do mesmo texto já gravado vale; texto novo pede de novo.
  if risk_recorded "$1" "$3"; then
    ui_warn "KMS virtual: aceite do risco já registrado em $3 ($(sed -n 's/.*"accepted_by": "\(.*\)".*/\1/p' "$3"))"
    return 0
  fi
  risk_show
  by=${POSSESSIO_RISK_BY:-${SUDO_USER:-root}}
  if ui_can_ask; then
    printf '  %s?%s Para usar mesmo assim, digite %sDE ACORDO%s (qualquer outra coisa volta): ' "$CY$CB" "$C0" "$CB" "$C0" >/dev/tty
    IFS= read -r ans </dev/tty || ans=""
    [ "$ans" = "DE ACORDO" ] || { ui_warn "risco não aceito"; return 1; }
    ui_ask POSSESSIO_RISK_BY "  quem está aceitando (fica na auditoria)" "$by" '[A-Za-z0-9._@+-]{1,128}'
    by=$POSSESSIO_RISK_BY
  else
    [ "${POSSESSIO_ACCEPT_SOFTWARE_KEY:-}" = DE_ACORDO ] && [ -n "${POSSESSIO_RISK_BY:-}" ] || {
      ui_err "$RISK_NOTTY_MSG"; return 1; }
  fi
  risk_write "$3" "$by" "$1" "$2" || return 1
  ui_warn "KMS virtual aceito por $by e registrado em $3 (a console mostra o aviso fixo e grava na trilha)"
}
