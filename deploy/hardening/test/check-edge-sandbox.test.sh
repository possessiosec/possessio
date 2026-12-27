#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-EX30, BK-EX31, BK-RY40, ST-742, ST-776: perfis seccomp (allowlist com recusa padrão) e AppArmor apertados do Envoy, do possessio-waf
# e do possessio-gate.
. "$(dirname "$0")/lib.sh"
h_sandbox
S="$H_DIR/check-edge-sandbox.sh"
F="$H_TEST/fixtures/edge-sandbox"

h_run "$S" "$F/seccomp-good.json"; h_expect "seccomp com recusa padrão e negação explícita passa" 0
h_run "$S" "$F/seccomp-allow-default.json"; h_expect "defaultAction SCMP_ACT_ALLOW é recusado" 1 "defaultAction"
h_run "$S" "$F/seccomp-log-default.json"; h_expect "defaultAction SCMP_ACT_LOG é recusado" 1 "defaultAction"
h_run "$S" "$F/seccomp-ptrace.json"; h_expect "ptrace permitido é recusado" 1 "ptrace"
h_run "$S" "$F/seccomp-mount-bpf.json"; h_expect "mount e bpf permitidos são recusados" 1 "bpf"
h_run "$S" "$F/seccomp-io-uring.json"; h_expect "io_uring permitido é recusado" 1 "io_uring_setup"
h_run "$S" "$F/seccomp-noexplicit.json"; h_expect "sem a negação explícita é recusado" 1 "negação explícita"
h_run "$S" "$F/seccomp-clone.json"; h_expect "clone sem filtro de flags de namespace é recusado" 1 "clone"
h_run "$S" "$F/seccomp-socket.json"; h_expect "socket sem filtro de família é recusado" 1 "socket"
h_run "$S" "$F/seccomp-socket-familia.json"; h_expect "socket só com filtro de família é recusado (ST-742)" 1 "SCTP"
h_run "$S" "$F/seccomp-socket-sctp.json"; h_expect "socket com protocolo 132 é recusado (ST-742)" 1 "132"
h_run "$S" "$F/seccomp-socket-alg.json"; h_expect "socket com AF_ALG é recusado (ST-742)" 1 "AF_ALG"
h_run "$S" "$F/seccomp-misordered.json"; h_expect "regra com action antes de names é recusada (forma)" 1 "forma"
h_run "$S" "$F/apparmor-good"; h_expect "AppArmor apertado passa" 0
h_run "$S" "$F/apparmor-file"; h_expect "regra file, é recusada" 1 "file,"
h_run "$S" "$F/apparmor-ptrace"; h_expect "sem deny ptrace é recusado" 1 "ptrace"
h_run "$S" "$F/apparmor-mount"; h_expect "mount permitido é recusado" 1 "mount"
h_run "$S" "$F/apparmor-shell"; h_expect "exec sem confinamento (ux) é recusado" 1 "ux"
h_run "$S" "$F/apparmor-exec"; h_expect "exec de binário além do próprio é recusado" 1 "/usr/bin/curl"
h_run "$S" "$F/apparmor-raw"; h_expect "rede raw é recusada" 1 "raw"
h_run "$S" "$F/apparmor-write"; h_expect "escrita fora do tmpfs é recusada" 1 "/**"
# Recusas da borda vão para a saída padrão e o journal (BK-BAN12): nenhum arquivo de log no perfil do Envoy,
# nem só de acréscimo (o Envoy abre com O_CREAT, e acréscimo nunca concede criar).
h_run "$S" "$F/apparmor-log-append"; h_expect "registro de recusas em arquivo, mesmo só acréscimo, é recusado" 1 "refused.log"
h_run "$S" "$F/apparmor-log-write"; h_expect "registro de recusas com escrita é recusado" 1 "refused.log"
h_run "$S" "$F/apparmor-log-other"; h_expect "acréscimo em outro arquivo é recusado" 1 "/var/log/possessio/**"
h_run "$S" "$F/apparmor-relay-obs"; h_expect "observação do relay no perfil do relay passa (BK-RY40)" 0
h_run "$S" "$F/apparmor-relay-obs-other"; h_expect "observação do relay em outro perfil é recusada" 1 "/var/lib/possessio-relay/*"
h_run "$S" "$F/apparmor-relay-obs-wide"; h_expect "relay gravando abaixo do diretório é recusado" 1 "/var/lib/possessio-relay/**"
h_run "$S" "$F/apparmor-procmem"; h_expect "sem deny de /proc/*/mem é recusado" 1 "mem"
h_run "$S" "$F/apparmor-sys"; h_expect "sem deny de escrita em /sys é recusado" 1 "/sys"
h_run "$S" "$F/apparmor-caps"; h_expect "capability liberada é recusada" 1 "capability"
h_run "$S" "$F/nao-existe.json"; h_expect "arquivo ausente é recusado" 1 "não encontrado"
h_run "$S"; h_expect "perfis do repositório (envoy, possessio-waf, possessio-gate, possessio-relay) passam" 0 "7 perfil"

# Sintaxe JSON real dos perfis (o checador lê por linhas); bun só se existir.
if command -v bun >/dev/null 2>&1; then
  for p in "$H_DIR"/seccomp/envoy.json "$H_DIR"/seccomp/possessio-waf.json "$H_DIR"/seccomp/possessio-gate.json "$H_DIR"/seccomp/possessio-relay.json; do
    [ -f "$p" ] || { h_failed "perfil $(basename "$p") existe"; continue; }
    h_run bun -e "const p=JSON.parse(require('fs').readFileSync(process.argv[1],'utf8')); if(!Array.isArray(p.syscalls)) process.exit(3)" "$p"
    h_expect "$(basename "$p") é JSON válido com syscalls" 0
  done
else
  echo "  (pulado) bun ausente: sintaxe JSON dos perfis não conferida"
fi
# Log do WAF para a console vai pelo journal (BK-CO22): nenhum perfil grava o waf.log, nem só por acréscimo.
mkdir -p "$H_TMP/aa"
awk '{ print } /^  \/possessio-waf mr,$/ { print "  /var/log/possessio-waf/waf.log a," }' "$H_DIR/apparmor/possessio-waf" >"$H_TMP/aa/possessio-waf"
h_run "$S" "$H_TMP/aa/possessio-waf"; h_expect "log do WAF no perfil, mesmo só acréscimo, é recusado" 1 "waf.log"
sed "s|^profile possessio-waf |profile possessio-outro |" "$H_TMP/aa/possessio-waf" >"$H_TMP/aa/possessio-outro"
h_run "$S" "$H_TMP/aa/possessio-outro"; h_expect "log do WAF fora do perfil possessio-waf é recusado" 1 "waf.log"
# O WAF abre /etc/possessio por os.OpenRoot (readOperatorFile): o perfil tem de dar leitura ao diretório, não só ao conteúdo.
h_run grep -qx '  /etc/possessio/ r,' "$H_DIR/apparmor/possessio-waf"; h_expect "perfil do WAF lê o diretório /etc/possessio (os.OpenRoot)" 0
h_done
