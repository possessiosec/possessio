# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Teto de aplicações protegidas por borda (BK-CD92). POSIX sh, só definições. É a fonte do número para os scripts do
# instalador (apps.sh, wizard.sh, guard.sh); o lado Go lê go/applimit.Max, e TestShellCeilingMatches (go/applimit)
# confere que os dois são iguais e que APPS_COUNT_RE casa exatamente 1..POSSESSIO_APPS_MAX. Para mudar o teto, mude
# aqui e em go/applimit/applimit.go, na mesma mudança.
#
# Uso: . "$HERE/lib/apps-max.sh"

# Quantas aplicações um apps.env pode declarar (POSSESSIO_APPS de 1 a este número).
POSSESSIO_APPS_MAX=128
# POSSESSIO_APPS válido: decimal sem zero à esquerda, de 1 a POSSESSIO_APPS_MAX.
# shellcheck disable=SC2034  # usada por quem carrega este arquivo
APPS_COUNT_RE='([1-9]|[1-9][0-9]|1[01][0-9]|12[0-8])'
# n de POSSESSIO_APP_n_*: a forma (até três dígitos, sem zero à esquerda); o teto é conferido à parte (apps_index_ok).
APPS_INDEX_RE='[1-9][0-9]{0,2}'

# apps_index_ok N: N é um índice de aplicação de 1 a POSSESSIO_APPS_MAX.
apps_index_ok() {
  printf '%s' "$1" | grep -Eqx "$APPS_INDEX_RE" && [ "$1" -le "$POSSESSIO_APPS_MAX" ]
}
