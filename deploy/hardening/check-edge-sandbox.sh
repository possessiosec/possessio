#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# BK-EX30, BK-EX31: confere os perfis seccomp e AppArmor da borda (Envoy, possessio-waf). Sem rede, sem kernel: só
# awk sobre os arquivos. Rode da raiz do repositório. Saída 0 = ok, 1 = recusa.
#
#   deploy/hardening/check-edge-sandbox.sh            # seccomp/{envoy,possessio-waf}.json, apparmor/possessio-{envoy,waf}
#   deploy/hardening/check-edge-sandbox.sh perfil ...  # *.json = seccomp; o resto = AppArmor
#
# seccomp (BK-EX30): defaultAction de recusa (SCMP_ACT_ERRNO ou SCMP_ACT_KILL*); nada de ptrace, mount, unshare/setns,
# keyctl, bpf, perf_event_open, userfaultfd, io_uring_*, kexec_*, módulos, process_vm_* etc. em regra que permite; e
# essas mesmas numa negação explícita (contrato legível, além do padrão). clone só com o filtro das flags de namespace
# (MASKED_EQ 0x7E020000), clone3 nunca permitido (não dá para filtrar a struct; ERRNO 38 faz a libc cair no clone),
# socket e personality só com argumento; socket com filtro de tipo e de protocolo, sem SCTP nem AF_ALG (ST-742). Forma exigida: em cada regra "names" vem antes de "action".
# AppArmor (BK-EX31): sem `file,` nem capability, mount ou ptrace liberados; deny de mount, ptrace, rede raw e packet,
# /proc/*/mem e escrita em /sys; nenhum exec permitido (o binário de entrada só precisa de `mr`), nada de ux/unconfined;
# escrita só em /tmp (tmpfs) e no socket do SPIRE agent; a única exceção é o registro de recusas da borda
# (S-0052, BK-BAN12), /var/log/possessio/refused.log, e só para acrescentar (`a`, nunca `w`), e o arquivo de
# observação do possessio-relay (BK-RY40), /var/lib/possessio-relay/*, só no perfil possessio-relay.
set -u
. "$(dirname "$0")/lib/common.sh"

targets=()
for a in "$@"; do
  case "$a" in
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    *) targets+=("$a") ;;
  esac
done
[ ${#targets[@]} -gt 0 ] || targets=("$HARDENING_DIR/seccomp/envoy.json" "$HARDENING_DIR/seccomp/possessio-waf.json" \
  "$HARDENING_DIR/seccomp/possessio-gate.json" "$HARDENING_DIR/seccomp/possessio-relay.json" \
  "$HARDENING_DIR/apparmor/possessio-envoy" "$HARDENING_DIR/apparmor/possessio-waf" "$HARDENING_DIR/apparmor/possessio-relay")

bad=0
profiles=0

FORBIDDEN="ptrace mount umount umount2 pivot_root chroot unshare setns keyctl add_key request_key bpf perf_event_open
userfaultfd io_uring_setup io_uring_enter io_uring_register kexec_load kexec_file_load init_module finit_module
delete_module create_module process_vm_readv process_vm_writev kcmp open_by_handle_at name_to_handle_at fsopen fsconfig
fsmount fspick move_mount open_tree mount_setattr pidfd_getfd swapon swapoff reboot syslog acct quotactl quotactl_fd iopl
ioperm settimeofday clock_settime clock_settime64 adjtimex clock_adjtime clock_adjtime64 sethostname setdomainname vm86
vm86old lookup_dcookie uselib nfsservctl fanotify_init clone3"
# Negação explícita mínima: o que a pergunta do dono citou e o que a CVE típica de fuga de contêiner usa.
EXPLICIT="ptrace mount umount2 unshare setns keyctl bpf perf_event_open userfaultfd io_uring_setup io_uring_enter
io_uring_register kexec_load kexec_file_load init_module finit_module process_vm_readv process_vm_writev"

SECCOMP='
function refuse(msg) { printf "recusado: %s: %s\n", file, msg; nbad++ }
function inset(x, set,    n, a, i) { n = split(set, a, /[ \n]+/); for (i = 1; i <= n; i++) if (a[i] == x) return 1; return 0 }
{ S = S " " $0 }
END {
  if (!match(S, /"defaultAction"[ \t]*:[ \t]*"[A-Z_]+"/)) refuse("sem defaultAction (BK-EX30)")
  else {
    d = substr(S, RSTART, RLENGTH); sub(/.*:[ \t]*"/, "", d); sub(/"$/, "", d)
    if (d !~ /^SCMP_ACT_(ERRNO|KILL|KILL_PROCESS|KILL_THREAD)$/) refuse("defaultAction " d " não recusa; use SCMP_ACT_ERRNO (BK-EX30)")
  }
  n = split(S, R, /"names"/)
  if (n < 2) refuse("sem regras \"names\" (BK-EX30)")
  if (R[1] ~ /"action"[ \t]*:/) refuse("forma: \"action\" antes do primeiro \"names\"; escreva names antes de action (BK-EX30)")
  denied = ""
  for (i = 2; i <= n; i++) {
    rec = R[i]
    t = rec; na = gsub(/"action"[ \t]*:/, "", t)
    if (na != 1) { refuse("forma: regra " (i - 1) " com " na " \"action\"; escreva names antes de action em cada regra (BK-EX30)"); continue }
    match(rec, /"action"[ \t]*:[ \t]*"[A-Z_]+"/); act = substr(rec, RSTART, RLENGTH); sub(/.*:[ \t]*"/, "", act); sub(/"$/, "", act)
    # A lista de names: do primeiro [ ao ] seguinte (sem classe [^]], que o BSD awk lê de outro jeito).
    ob = index(rec, "["); cb = index(substr(rec, ob + 1), "]")
    if (ob == 0 || cb == 0) { refuse("forma: regra " (i - 1) " sem lista de names (BK-EX30)"); continue }
    lst = substr(rec, ob + 1, cb - 1); gsub(/[" \t]/, "", lst)
    m = split(lst, N, ",")
    hasargs = (rec ~ /"args"[ \t]*:[ \t]*\[[ \t]*\{/)
    allow = (act !~ /^SCMP_ACT_(ERRNO|KILL|KILL_PROCESS|KILL_THREAD)$/)
    for (j = 1; j <= m; j++) {
      s = N[j]
      if (!allow) { denied = denied " " s; continue }
      if (inset(s, forbidden)) refuse(s " permitido (" act "); precisa ser recusado (BK-EX30)")
      if (s == "clone" && !(hasargs && rec ~ /2114060288/ && rec ~ /SCMP_CMP_MASKED_EQ/))
        refuse("clone permitido sem o filtro das flags de namespace (MASKED_EQ 2114060288) (BK-EX30)")
      if ((s == "socket" || s == "personality") && !hasargs) refuse(s " permitido sem filtro de argumento (BK-EX30)")
      # ST-742: socket com família, tipo (MASKED_EQ, que ignora SOCK_NONBLOCK e SOCK_CLOEXEC) e protocolo. Só a
      # família não basta: AF_INET com SOCK_SEQPACKET e protocolo 0 abre SCTP (o passo de root do nginx2root).
      if (s == "socket" && hasargs) {
        if (rec !~ /"index"[ \t]*:[ \t]*1[ \t]*,[^}]*SCMP_CMP_MASKED_EQ/ || rec !~ /"index"[ \t]*:[ \t]*2[ \t]*,/)
          refuse("socket permitido sem filtro de tipo (index 1, MASKED_EQ) e de protocolo (index 2): abre SCTP (ST-742)")
        if (rec ~ /"index"[ \t]*:[ \t]*2[ \t]*,[ \t]*"value"[ \t]*:[ \t]*132[^0-9]/)
          refuse("socket permitido com protocolo 132 (SCTP) (ST-742)")
        if (rec ~ /"index"[ \t]*:[ \t]*0[ \t]*,[ \t]*"value"[ \t]*:[ \t]*38[^0-9]/)
          refuse("socket permitido com AF_ALG (38) (ST-742)")
      }
    }
  }
  m = split(explicit, E, /[ \n]+/); miss = ""
  for (j = 1; j <= m; j++) if (E[j] != "" && !inset(E[j], denied)) miss = miss " " E[j]
  if (miss != "") refuse("falta a negação explícita (SCMP_ACT_ERRNO) de:" miss " (BK-EX30)")
  printf "@ %d\n", nbad
}'

APPARMOR='
function refuse(msg) { printf "recusado: %s: %s\n", file, msg; nbad++ }
{
  l = $0; sub(/^[ \t]+/, "", l)
  if (l ~ /^#include/ || l ~ /^#/ || l == "") next
  sub(/[ \t]+#.*$/, "", l); sub(/[ \t]*,[ \t]*$/, "", l)
  if (l ~ /^profile[ \t]/) { prof = 1; split(l, P, /[ \t]+/); pname = P[2]; next }
  deny = (l ~ /^(audit[ \t]+)?deny[ \t]/)
  r = l; sub(/^(audit[ \t]+)?(deny|allow)[ \t]+/, "", r); sub(/^owner[ \t]+/, "", r)
  if (r == "file" && !deny) refuse("regra file, libera todo o sistema de arquivos (BK-EX31)")
  if (r ~ /^capability([ \t]|$)/ && !deny) refuse("capability liberada: " l " (BK-EX31)")
  if (r ~ /^(mount|remount|umount|pivot_root)([ \t]|$)/) { if (deny) { if (r ~ /^mount/) dmount = 1 } else refuse("mount liberado: " l " (BK-EX31)") }
  if (r ~ /^ptrace([ \t]|$)/) { if (deny) dptrace = 1; else refuse("ptrace liberado: " l " (BK-EX31)") }
  if (r ~ /^network([ \t]|$)/) {
    if (deny) { if (r ~ /raw/) draw = 1; if (r ~ /packet/) dpacket = 1 }
    else if (r == "network" || r ~ /raw|packet/) refuse("rede além de tcp/udp inet/inet6: " l " (raw/packet) (BK-EX31)")
  }
  if (r ~ /^(\/|@\{)/) {
    np = split(r, T, /[ \t]+/); path = T[1]; perm = T[np]
    if (deny) {
      if (path ~ /^@\{PROC\}\/\*\/mem/) dmem = 1
      if (path ~ /^\/sys\/\*\*/ && perm ~ /w/) dsys = 1
    } else {
      if (perm ~ /[uU]x/ || r ~ /unconfined/) refuse("exec sem confinamento (ux/unconfined): " l " (BK-EX31)")
      else if (perm ~ /x/) refuse("exec de binário além do próprio: " path " (o de entrada só precisa de mr) (BK-EX31)")
      if (perm ~ /[wa]/ && path !~ /^\/tmp\// && path !~ /^\/run\/spire\/agent-sockets\// && !(path == "/var/log/possessio/refused.log" && perm == "a") \
          && !(pname == "possessio-relay" && path == "/var/lib/possessio-relay/*" && perm == "rw"))
        refuse("escrita fora do tmpfs: " path " (BK-EX31)")
    }
  }
}
END {
  if (!prof) refuse("sem linha profile (BK-EX31)")
  if (!dmount) refuse("sem deny mount (BK-EX31)")
  if (!dptrace) refuse("sem deny ptrace (BK-EX31)")
  if (!draw) refuse("sem deny network raw (BK-EX31)")
  if (!dpacket) refuse("sem deny network packet (BK-EX31)")
  if (!dmem) refuse("sem deny de @{PROC}/*/mem (BK-EX31)")
  if (!dsys) refuse("sem deny de escrita em /sys/** (BK-EX31)")
  printf "@ %d\n", nbad
}'

# BSD awk não aceita quebra de linha em -v.
FORBIDDEN=$(printf '%s' "$FORBIDDEN" | tr '\n' ' ')
EXPLICIT=$(printf '%s' "$EXPLICIT" | tr '\n' ' ')

run() { # programa arquivo
  local out line label=${2#"$REPO_ROOT"/} done=0
  if [ "$1" = seccomp ]; then
    out=$(awk -v file="$label" -v forbidden="$FORBIDDEN" -v explicit="$EXPLICIT" "$SECCOMP" "$2" 2>&1)
  else
    out=$(awk -v file="$label" "$APPARMOR" "$2" 2>&1)
  fi
  while IFS= read -r line; do
    case "$line" in
      "@ "*) bad=$((bad + ${line#@ })); done=1 ;;
      *) [ -n "$line" ] && printf '%s\n' "$line" ;;
    esac
  done <<EOF
$out
EOF
  # Falha fechada: awk que quebrou não aprova o perfil.
  [ "$done" = 1 ] || { printf 'recusado: %s: checador não concluiu a leitura\n' "$label"; bad=$((bad + 1)); }
}

for t in "${targets[@]}"; do
  if [ ! -f "$t" ]; then
    printf 'recusado: %s: não encontrado\n' "$t"
    bad=$((bad + 1))
    continue
  fi
  profiles=$((profiles + 1))
  case "$t" in
    *.json) run seccomp "$t" ;;
    *) run apparmor "$t" ;;
  esac
done

if [ "$bad" -gt 0 ]; then
  echo "check-edge-sandbox: $bad recusa(s) em $profiles perfil(is) (BK-EX30, BK-EX31)"
  exit 1
fi
echo "check-edge-sandbox: ok, $profiles perfil(is) da borda apertado(s) (BK-EX30, BK-EX31)"
