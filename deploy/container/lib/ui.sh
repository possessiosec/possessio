# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Interface de terminal do instalador (S-0040, BK-CD60..CD64). POSIX sh, sem dependência além de printf, stty e tput
# quando existem. Com TTY: cores, etapas numeradas, spinner e barras de progresso, perguntas interativas. Sem TTY
# (pipe, CI, systemd), com NO_COLOR ou com --plain: linhas simples com data, nada de códigos de controle. Tudo vai
# também para o log ($UI_LOG), sem cor, para auditoria.
#
# Uso: . lib/ui.sh; ui_init; ui_step 1 9 "Atualizar o sistema"; ui_run "apt" cmd...; ui_bar 40 100 "pacotes"; ui_ok "..."

UI_LOG=${UI_LOG:-/dev/null}
UI_FANCY=0 UI_W=72
ui_init() {
  if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${UI_PLAIN:-0}" != 1 ] && [ "${TERM:-dumb}" != dumb ]; then
    UI_FANCY=1
    UI_W=$( (stty size 2>/dev/null </dev/tty || echo "24 80") | awk '{ print $2 }')
    [ "$UI_W" -gt 100 ] && UI_W=100
    [ "$UI_W" -lt 50 ] && UI_W=50
    C0=$(printf '\033[0m') CB=$(printf '\033[1m') CD=$(printf '\033[2m') CR=$(printf '\033[31m') CG=$(printf '\033[32m')
    CY=$(printf '\033[33m') CC=$(printf '\033[36m') CM=$(printf '\033[35m')
  else
    C0='' CB='' CD='' CR='' CG='' CY='' CC='' CM=''
  fi
}
ui_log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >>"$UI_LOG" 2>/dev/null || true; }
ui_line() { # ui_line <texto> (sem TTY ganha data)
  ui_log "$1"
  if [ "$UI_FANCY" = 1 ]; then printf '%s\n' "$1"; else printf '%s %s\n' "$(date -u +%H:%M:%S)" "$1" | sed 's/\x1b\[[0-9;]*m//g'; fi
}

ui_banner() {
  if [ "$UI_FANCY" = 1 ]; then
    printf '\n%s' "$CM$CB"
    printf '%s\n' '   ___                         _       ' '  | _ \___ ______ ___ ______(_)___   ' \
      '  |  _/ _ (_-<_-</ -_|_-<_-<| / _ \  ' '  |_| \___/__/__/\___/__/__/|_\___/  '
    printf '%s  %s%s\n\n' "$C0$CD" "$1" "$C0"
  else ui_line "== $1"; fi
}

ui_step() { # ui_step <n> <total> <título>
  ui_log "etapa $1/$2: $3"
  if [ "$UI_FANCY" = 1 ]; then printf '\n%s[%s/%s]%s %s%s%s\n' "$CC$CB" "$1" "$2" "$C0" "$CB" "$3" "$C0"
  else printf '%s [%s/%s] %s\n' "$(date -u +%H:%M:%S)" "$1" "$2" "$3"; fi
}
ui_ok()   { ui_log "ok: $1";    if [ "$UI_FANCY" = 1 ]; then printf '  %s✔%s %s\n' "$CG" "$C0" "$1"; else ui_line "  ok: $1"; fi; }
ui_warn() { ui_log "aviso: $1"; if [ "$UI_FANCY" = 1 ]; then printf '  %s▲%s %s\n' "$CY" "$C0" "$1"; else ui_line "  aviso: $1"; fi; }
ui_err()  { ui_log "erro: $1";  if [ "$UI_FANCY" = 1 ]; then printf '  %s✖ %s%s\n' "$CR" "$1" "$C0" >&2; else ui_line "  erro: $1" >&2; fi; }
ui_info() { ui_log "$1";        if [ "$UI_FANCY" = 1 ]; then printf '  %s%s%s\n' "$CD" "$1" "$C0"; else ui_line "  $1"; fi; }

ui_bar() { # ui_bar <atual> <total> <rótulo>: barra na mesma linha (TTY) ou uma linha a cada 10% (sem TTY)
  cur=$1 tot=$2 lab=$3
  [ "$tot" -gt 0 ] 2>/dev/null || tot=1
  [ "$cur" -gt "$tot" ] && cur=$tot
  pct=$((cur * 100 / tot))
  if [ "$UI_FANCY" = 1 ]; then
    w=$((UI_W - 34)); [ "$w" -lt 10 ] && w=10
    fill=$((pct * w / 100))
    bar=$(printf "%${fill}s" '' | tr ' ' '#')$(printf "%$((w - fill))s" '' | tr ' ' '.')
    printf '\r  %s%s%s %3d%%  %-18.18s' "$CG" "$bar" "$C0" "$pct" "$lab"
  else
    step=$((pct / 10))
    if [ "$step" != "${UI_LASTSTEP:-x}" ]; then UI_LASTSTEP=$step; printf '%s   %3d%% %s\n' "$(date -u +%H:%M:%S)" "$pct" "$lab"; fi
  fi
}
ui_bar_done() { if [ "$UI_FANCY" = 1 ]; then printf '\r%*s\r' "$UI_W" ''; fi; UI_LASTSTEP=x; }

ui_run() { # ui_run <rótulo> <comando...>: spinner enquanto roda; saída no log; falha mostra o fim do log
  lab=$1; shift
  ui_log "\$ $*"
  if [ "$UI_FANCY" = 1 ]; then
    "$@" >>"$UI_LOG" 2>&1 &
    pid=$!; i=0
    while kill -0 "$pid" 2>/dev/null; do
      case $((i % 4)) in 0) s='|' ;; 1) s='/' ;; 2) s='-' ;; *) s='\' ;; esac
      printf '\r  %s%s%s %s' "$CC" "$s" "$C0" "$lab"; i=$((i + 1)); sleep 1 2>/dev/null || sleep 1
    done
    wait "$pid"; rc=$?
    printf '\r%*s\r' "$UI_W" ''
  else
    ui_line "  ... $lab"
    "$@" >>"$UI_LOG" 2>&1; rc=$?
  fi
  if [ "$rc" = 0 ]; then ui_ok "$lab"; else ui_err "$lab (código $rc; detalhes em $UI_LOG)"; tail -5 "$UI_LOG" 2>/dev/null | sed 's/^/      /' >&2; fi
  return "$rc"
}

# Perguntas: só com TTY e sem --answers; senão vale a resposta do arquivo ou o padrão (e é registrado no log).
UI_INTERACTIVE=0
ui_can_ask() { [ "$UI_INTERACTIVE" = 1 ] && [ -r /dev/tty ]; }
ui_ask() { # ui_ask <var> <pergunta> <padrão> [regex de validação]
  var=$1 q=$2 def=$3 re=${4:-.*}
  eval "cur=\${$var:-}"
  [ -n "$cur" ] && { ui_log "resposta $var=$cur (arquivo)"; return 0; }
  if ! ui_can_ask; then eval "$var=\$def"; ui_log "resposta $var=$def (padrão)"; return 0; fi
  while :; do
    printf '  %s?%s %s %s[%s]%s ' "$CY$CB" "$C0" "$q" "$CD" "$def" "$C0" >/dev/tty
    IFS= read -r ans </dev/tty || ans=""
    [ -z "$ans" ] && ans=$def
    if printf '%s' "$ans" | grep -Eqx -- "$re"; then eval "$var=\$ans"; ui_log "resposta $var=$ans"; return 0; fi
    printf '    %sresposta inválida%s\n' "$CR" "$C0" >/dev/tty
  done
}
ui_confirm() { # ui_confirm <pergunta> <s|n padrão>: 0 = sim
  def=$2
  if ! ui_can_ask; then [ "$def" = s ]; return; fi
  printf '  %s?%s %s %s[%s]%s ' "$CY$CB" "$C0" "$1" "$CD" "$( [ "$def" = s ] && echo S/n || echo s/N )" "$C0" >/dev/tty
  IFS= read -r ans </dev/tty || ans=""
  case "${ans:-$def}" in s|S|y|Y|sim|yes) return 0 ;; *) return 1 ;; esac
}
ui_choose() { # ui_choose <var> <pergunta> <padrão> <opção:descrição>...
  var=$1 q=$2 def=$3; shift 3
  eval "cur=\${$var:-}"
  [ -n "$cur" ] && { ui_log "resposta $var=$cur (arquivo)"; return 0; }
  if ! ui_can_ask; then eval "$var=\$def"; ui_log "resposta $var=$def (padrão)"; return 0; fi
  printf '  %s?%s %s\n' "$CY$CB" "$C0" "$q" >/dev/tty
  for o in "$@"; do printf '      %s%s%s  %s\n' "$CB" "${o%%:*}" "$C0" "${o#*:}" >/dev/tty; done
  opts=$(for o in "$@"; do printf '%s|' "${o%%:*}"; done | sed 's/|$//')
  ui_ask "$var" "escolha" "$def" "$opts"
}

# ui_check_choice <var> <opção>...: avisa quando o arquivo de respostas traz um valor fora das opções (vazio passa).
# O ui_choose aceita o valor do arquivo como está, e um valor errado só aparecia mais adiante, ou nunca.
ui_check_choice() {
  var=$1; shift
  eval "cur=\${$var:-}"
  [ -n "$cur" ] || return 0
  for o in "$@"; do [ "$cur" = "$o" ] && return 0; done
  ui_warn "$var=$cur não é uma das opções ($*); confira o arquivo de respostas (docs/self-install.md, seção Answers file)"
  return 1
}

ui_summary_row() { # ui_summary_row <camada> <estado ok|warn|off> <detalhe>
  case "$2" in ok) m="$CG●$C0" ;; warn) m="$CY●$C0" ;; *) m="$CD○$C0" ;; esac
  ui_log "camada $1: $2 $3"
  if [ "$UI_FANCY" = 1 ]; then printf '  %s %-26s %s%s%s\n' "$m" "$1" "$CD" "$3" "$C0"; else ui_line "  [$2] $1: $3"; fi
}
