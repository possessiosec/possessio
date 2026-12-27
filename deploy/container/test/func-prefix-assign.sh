#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# `VAR=valor funcao args` vale só durante a chamada no bash, mas no sh do macOS (bash em modo POSIX) a atribuição fica
# depois que a função volta: a próxima chamada da mesma função herda o valor sem pedir, e o teste passa ou falha
# conforme o shell de quem rodou (o POSIX deixa sem especificação). Este check lista cada atribuição assim em que uma
# chamada posterior da mesma função não repõe a variável. Exporte e desfaça à vista (VAR=x; export VAR; f; unset VAR)
# ou ponha a variável na chamada seguinte também.
#   func-prefix-assign.sh RAIZ|ARQUIVO...   lista cada linha e sai 1; sem nenhuma, sai 0.
# Conta funções definidas no próprio arquivo; ignora comentários e o corpo de here-documents.
status=0
for root in "$@"; do
  if [ -f "$root" ]; then
    files=$root
  elif git -C "$root" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    files=$(git -C "$root" ls-files -- '*.sh' '*.bash' | sed "s#^#$root/#")
  else
    files=$(find "$root" -type f \( -name '*.sh' -o -name '*.bash' \))
  fi
  for f in $files; do
    [ -f "$f" ] || continue
    hits=$(awk -v F="$f" '
      # Separa as linhas de comando (fora de comentário e de here-document) e acha as funções do arquivo.
      {
        line = $0
        if (hd != "") { t = line; if (hdtab) sub(/^\t+/, "", t); if (t == hd) hd = ""; next }
        if (line ~ /^[ \t]*#/) next
        if (match(line, /<<-?[ \t]*["\047]?[A-Za-z_][A-Za-z0-9_]*["\047]?/) && substr(line, RSTART, 3) != "<<<") {
          d = substr(line, RSTART, RLENGTH); hdtab = (d ~ /^<<-/); sub(/^<<-?[ \t]*/, "", d); gsub(/["\047]/, "", d); hd = d
        }
        n++; L[n] = line; N[n] = NR
        if (match(line, /^[ \t]*(function[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*\(\)[ \t]*[{(]/)) {
          d = substr(line, RSTART, RLENGTH); sub(/^[ \t]*(function[ \t]+)?/, "", d); sub(/[ \t]*\(.*/, "", d); fn[d] = 1
        }
      }
      # calls(s): cada chamada de função do arquivo em s, como "função|VAR1 VAR2" (as variáveis postas antes dela).
      function calls(s,   out, rest, seg, w, vars, k, m) {
        out = ""; rest = s
        # Depois de ( ou $( a atribuição morre com o subshell: o segmento leva @ e não conta como posta.
        gsub(/\$?\(/, "\n@", rest)
        gsub(/&&|\|\||[;|&){}`]/, "\n", rest)
        gsub(/(^|[ \t\n])(then|do|else|elif|if|while|until|!)[ \t]/, "\n", rest)
        m = split(rest, seg, "\n")
        for (k = 1; k <= m; k++) {
          w = seg[k]; vars = ""; sh = (w ~ /^@/)
          sub(/^@?[ \t]+/, "", w); sub(/^@/, "", w)
          while (match(w, /^[A-Za-z_][A-Za-z0-9_]*=("[^"]*"|\047[^\047]*\047|[^ \t"\047]*)+[ \t]+/)) {
            v = substr(w, 1, RLENGTH); sub(/=.*/, "", v); vars = vars " " v; w = substr(w, RLENGTH + 1)
          }
          v = w; sub(/[ \t].*/, "", v)
          if (sh) vars = ""
          if (v in fn) out = out "\n" v "|" vars " "
        }
        return out
      }
      # resets(s, V): s põe ou tira V fora de uma chamada (V=..., export V, unset V, local V, read V).
      function resets(s, V) {
        return s ~ ("(^|[;&|({ \t])(export|unset|local|readonly|declare|typeset|read)([ \t]+-[A-Za-z]+)*[ \t]+([A-Za-z_][A-Za-z0-9_]*[ \t]+)*" V "([= \t;]|$)") || \
               s ~ ("(^|[;&|({]|then|do|else)[ \t]*" V "=[^ \t;]*[ \t]*($|;|&&|\\|\\|)")
      }
      END {
        for (i = 1; i <= n; i++) {
          c = calls(L[i]); if (c == "") continue
          m = split(c, ev, "\n")
          for (e = 2; e <= m; e++) {
            split(ev[e], pv, "|"); f1 = pv[1]; nv = split(pv[2], vs, " ")
            for (x = 1; x <= nv; x++) {
              V = vs[x]
              for (j = i + 1; j <= n; j++) {
                if (resets(L[j], V)) break
                c2 = calls(L[j]); if (c2 == "") continue
                if (index(c2, "\n" f1 "|") && !index(c2, "\n" f1 "| " V " ") && c2 !~ ("\n" f1 "\\|[^\n]* " V " ")) {
                  printf "%s:%d: %s=... %s; a linha %d chama %s sem repor %s\n", F, N[i], V, f1, N[j], f1, V
                  break
                }
                if (c2 ~ ("\n" f1 "\\|[^\n]* " V " ")) break
              }
            }
          }
        }
      }' "$f")
    [ -n "$hits" ] || continue
    printf '%s\n' "$hits" | sed 's#^#func-prefix-assign: #' >&2
    status=1
  done
done
exit "$status"
