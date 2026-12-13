# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Achata YAML em linhas `caminho=valor` para os checadores do hardening (BK-EX20..EX39), sem yq nem rede. awk POSIX
# (BSD awk do macOS, mawk e gawk). Segmentos do caminho separados por `|`, item de lista como `#N`:
#   static_resources|listeners|#0|name=edge
#   spec|egress|#1|to|#0|podSelector|matchLabels|possessio.component=gate
# Cobre o subconjunto que a suíte usa: mapas e listas em bloco, coleções em fluxo ({...} e [...], também em várias
# linhas), aspas simples e duplas, comentários, bloco literal (| e >, valor vira <bloco>), âncora de mapa (&x) e
# mesclagem (<<: *x) com a chave do próprio mapa vencendo a da âncora, como no Compose. Documentos separados por
# `---` saem como uma linha `---`. Forma não reconhecida sai como `!parse=...`: quem consome RECUSA (falha fechada).
#
#   awk -f deploy/hardening/lib/yamlflat.awk arquivo.yaml

function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }

function unq(s) {
  s = trim(s)
  if (length(s) >= 2 && ((s ~ /^".*"$/) || (s ~ /^'.*'$/))) s = substr(s, 2, length(s) - 2)
  return s
}

function J(p, k) { return p == "" ? k : p "|" k }

# Aspas só abrem no início de um token, para não confundir apóstrofo de texto com string.
function opens(s, i,    pc) {
  if (i == 1) return 1
  pc = substr(s, i - 1, 1)
  return pc ~ /[ \t\[{,:]/
}

# Tira o comentário (# no início ou depois de espaço, fora de aspas).
function stripc(s,    i, c, q) {
  q = ""
  for (i = 1; i <= length(s); i++) {
    c = substr(s, i, 1)
    if (q != "") { if (c == q) q = ""; continue }
    if ((c == "\"" || c == "'") && opens(s, i)) { q = c; continue }
    if (c == "#" && (i == 1 || substr(s, i - 1, 1) ~ /[ \t]/)) return substr(s, 1, i - 1)
  }
  return s
}

# Saldo de [ { abertos fora de aspas (> 0: a coleção em fluxo continua na próxima linha).
function bal(s,    i, c, q, b) {
  q = ""; b = 0
  for (i = 1; i <= length(s); i++) {
    c = substr(s, i, 1)
    if (q != "") { if (c == q) q = ""; continue }
    if ((c == "\"" || c == "'") && opens(s, i)) { q = c; continue }
    if (c == "[" || c == "{") b++
    else if (c == "]" || c == "}") b--
  }
  return b
}

function isdash(c) { return c == "-" || substr(c, 1, 2) == "- " }

function iskey(c) {
  if (c ~ /^"[^"]*":( |$)/ || c ~ /^'[^']*':( |$)/) return 1
  if (c ~ /^["'\[{]/) return 0
  return c ~ /^[^:]+:( |$)/
}

function emit(p, v,    d, rel) {
  no++; op[no] = p; ov[no] = v; mt[no] = merging; mk[no] = mkey
  for (d = 1; d <= depth; d++) {
    if (anc[d] != "" && index(p, path[d] "|") == 1) {
      rel = substr(p, length(path[d]) + 2)
      abuf[anc[d]] = abuf[anc[d]] rel "=" v "\n"
    }
  }
}

function bad(what) { no++; op[no] = "!parse"; ov[no] = what " (linha " NR ")"; mt[no] = 0 }

function push(p, n, same, a) {
  depth++; path[depth] = p; ind[depth] = n; pend[depth] = 1; psame[depth] = same; anc[depth] = a
  typ[depth] = ""; cnt[depth] = 0
}

function pushc(p, n, t) {
  depth++; path[depth] = p; ind[depth] = n; pend[depth] = 0; psame[depth] = 0; anc[depth] = ""
  typ[depth] = t; cnt[depth] = 0
}

function merge(base, v,    a, nl, i, ln, eq, rel, pm, sm) {
  a = trim(v)
  if (substr(a, 1, 1) != "*") { bad("<< sem *alias"); return }
  a = substr(a, 2)
  if (!(a in abuf)) { bad("âncora desconhecida " a); return }
  nl = split(abuf[a], L, "\n")
  pm = merging; sm = mkey
  for (i = 1; i <= nl; i++) {
    ln = L[i]
    if (ln == "") continue
    eq = index(ln, "=")
    rel = substr(ln, 1, eq - 1)
    merging = 1
    mkey = J(base, rel); sub(/\|.*/, "", rel); mkey = J(base, rel)
    emit(J(base, substr(ln, 1, eq - 1)), substr(ln, eq + 1))
  }
  merging = pm; mkey = sm
}

# ---------------------------------------------------------------- fluxo

function fws() { while (FP <= length(FSTR) && substr(FSTR, FP, 1) ~ /[ \t]/) FP++ }
function fch() { return substr(FSTR, FP, 1) }

function fkey(    c, st, k) {
  fws(); c = fch()
  if (c == "\"" || c == "'") {
    FP++; st = FP
    while (FP <= length(FSTR) && fch() != c) FP++
    k = substr(FSTR, st, FP - st); FP++
  } else {
    st = FP
    while (FP <= length(FSTR) && fch() !~ /[:,}]/) FP++
    k = trim(substr(FSTR, st, FP - st))
  }
  fws()
  if (fch() == ":") FP++
  return k
}

function fval(p,    c, k, i, v, q, st) {
  fws(); c = fch()
  if (c == "{") {
    FP++; i = 0
    while (1) {
      fws(); c = fch()
      if (c == "}") { FP++; if (i == 0) emit(p, "{}"); return }
      if (c == "") { bad("mapa em fluxo sem }"); return }
      k = fkey(); i++
      fws(); c = fch()
      if (c == "," || c == "}") emit(J(p, k), "")
      else fval(J(p, k))
      fws(); c = fch()
      if (c == ",") { FP++; continue }
      if (c == "}") { FP++; return }
      bad("mapa em fluxo malformado"); return
    }
  }
  if (c == "[") {
    FP++; i = 0
    while (1) {
      fws(); c = fch()
      if (c == "]") { FP++; if (i == 0) emit(p, "[]"); return }
      if (c == "") { bad("lista em fluxo sem ]"); return }
      fval(p "|#" i); i++
      fws(); c = fch()
      if (c == ",") { FP++; continue }
      if (c == "]") { FP++; return }
      bad("lista em fluxo malformada"); return
    }
  }
  if (c == "\"" || c == "'") {
    q = c; FP++; st = FP
    while (FP <= length(FSTR) && fch() != q) FP++
    v = substr(FSTR, st, FP - st); FP++
    emit(p, v); return
  }
  st = FP
  while (FP <= length(FSTR) && fch() !~ /[,}\]]/) FP++
  emit(p, trim(substr(FSTR, st, FP - st)))
}

function flow(s, p) {
  FSTR = s; FP = 1
  fval(p)
  fws()
  if (FP <= length(FSTR)) bad("texto depois da coleção em fluxo")
}

# ---------------------------------------------------------------- bloco

function handle(n, c,    rest, off, k, v, idx, p, a, m) {
  while (depth > 0) {
    if (pend[depth]) {
      if (n > ind[depth] || (n == ind[depth] && psame[depth] && isdash(c))) {
        pend[depth] = 0; ind[depth] = n; typ[depth] = isdash(c) ? "s" : "m"; cnt[depth] = 0
        if (substr(c, 1, 1) == "[" || substr(c, 1, 1) == "{") { flow(c, path[depth]); depth--; return }
        break
      }
      emit(path[depth], ""); depth--; continue
    }
    if (n < ind[depth]) { depth--; continue }
    if (n == ind[depth] && typ[depth] == "s" && !isdash(c)) { depth--; continue }
    break
  }
  if (depth == 0) pushc("", n, isdash(c) ? "s" : "m")
  if (n != ind[depth]) { bad("indentação inesperada: " c); return }

  if (isdash(c)) {
    if (typ[depth] != "s") { bad("item de lista dentro de mapa: " c); return }
    idx = cnt[depth]++; p = path[depth] "|#" idx
    rest = (c == "-") ? "" : trim(substr(c, 2))
    if (rest == "") { push(p, n, 0, ""); return }
    off = index(c, rest) - 1
    if (substr(rest, 1, 1) == "[" || substr(rest, 1, 1) == "{") { flow(rest, p); return }
    if (iskey(rest)) { pushc(p, n + off, "m"); handle(n + off, rest); return }
    if (isdash(rest)) { pushc(p, n + off, "s"); handle(n + off, rest); return }
    emit(p, unq(rest)); return
  }

  if (typ[depth] != "m" || !iskey(c)) { bad("linha não reconhecida: " c); return }
  if (substr(c, 1, 1) == "\"" || substr(c, 1, 1) == "'") {
    m = index(substr(c, 2), substr(c, 1, 1))
    k = substr(c, 2, m - 1)
    v = trim(substr(c, m + 3))
  } else {
    m = match(c, /:( |$)/)
    k = trim(substr(c, 1, m - 1))
    v = trim(substr(c, m + 1))
  }
  p = J(path[depth], k)
  if (k == "<<") { merge(path[depth], v); return }
  a = ""
  if (substr(v, 1, 1) == "&") {
    a = substr(v, 2); sub(/[ \t].*/, "", a)
    v = trim(substr(v, length(a) + 2))
  }
  if (v == "") { push(p, n, 1, a); return }
  if (v ~ /^[|>][-+0-9]*$/) { blk = 1; blkind = n; emit(p, "<bloco>"); return }
  if (substr(v, 1, 1) == "[" || substr(v, 1, 1) == "{") { flow(v, p); return }
  emit(p, unq(v))
}

function closeall() {
  while (depth > 0) { if (pend[depth]) emit(path[depth], ""); depth-- }
}

function flushdoc(    i, j, skip) {
  closeall()
  for (i = 1; i <= no; i++) {
    skip = 0
    if (mt[i]) {
      for (j = 1; j <= no; j++) {
        if (!mt[j] && (op[j] == mk[i] || index(op[j], mk[i] "|") == 1)) { skip = 1; break }
      }
    }
    if (!skip) print op[i] "=" ov[i]
  }
  no = 0; depth = 0; blk = 0; cont = ""
  for (k in abuf) delete abuf[k]
}

BEGIN { no = 0; depth = 0; blk = 0; cont = ""; merging = 0; mkey = "" }

{
  line = $0
  sub(/\r$/, "", line)
  if (blk) {
    if (line ~ /^[ \t]*$/) next
    if (match(line, /[^ ]/) - 1 > blkind) next
    blk = 0
  }
  if (cont == "" && line ~ /^(---|\.\.\.)([ \t]|$)/) { flushdoc(); print "---"; next }
  l2 = stripc(line)
  if (cont != "") { l2 = cont " " trim(l2) }
  if (l2 ~ /^[ \t]*$/) next
  if (bal(l2) > 0) { cont = l2; next }
  cont = ""
  n = match(l2, /[^ ]/) - 1
  handle(n, trim(l2))
}

END {
  if (cont != "") bad("coleção em fluxo sem fechamento")
  flushdoc()
}
