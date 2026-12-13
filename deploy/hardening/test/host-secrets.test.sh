#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-H30 (host imutável, só documentação e configuração) e BK-H40/H41 (segredos fora de env, imagem e Git).
. "$(dirname "$0")/lib.sh"
h_sandbox
H="$H_DIR/host"
S="$H_DIR/secrets"

if command -v bun >/dev/null 2>&1; then
  h_run bun -e 'const s=Bun.TOML.parse(require("fs").readFileSync(process.argv[1],"utf8")).settings;
    if(s["host-containers"].admin.enabled!==false) throw "admin"; if(s.kernel.lockdown!=="integrity") throw "lockdown";
    if(s.kubernetes["node-taints"]["possessio/pool"]!=="tier0:NoSchedule") throw "taint"' "$H/bottlerocket.toml"
  h_expect "Bottlerocket: TOML válido, admin desligado, lockdown, nós tier-0" 0
  h_run bun -e 'const y=Bun.YAML.parse(require("fs").readFileSync(process.argv[1],"utf8"));
    if(y.variant!=="flatcar") throw "variant"; const f=y.storage.files.map(x=>x.path);
    for (const p of ["/etc/ssh/sshd_config.d/10-possessio.conf","/etc/sysctl.d/90-possessio.conf","/etc/selinux/config"]) if(!f.includes(p)) throw p' "$H/flatcar.bu"
  h_expect "Flatcar: Butane válido com SSH, sysctl e SELinux" 0
fi
for f in cis-level2.md cis-level2.pt-BR.md; do
  n=$(grep -cE '^\| (1[0-2]|[1-9]) \|' "$H/$f")
  [ "$n" -eq 12 ] && h_pass "$f: 12 controles" || h_failed "$f: 12 controles" "$n"
done
grep -q 'PermitRootLogin no' "$H/flatcar.bu" && grep -q 'PasswordAuthentication no' "$H/flatcar.bu" && h_pass "Flatcar sem root nem senha no SSH" || h_failed "Flatcar sem root nem senha no SSH"

if grep -REn '(password|secret|token)[[:space:]]*[:=][[:space:]]*"?[A-Za-z0-9+/]{12,}' "$S" | grep -v -E 'secretKey|_file|path|remoteRef|token_path|token-file' | grep -q .; then
  h_failed "nenhum segredo literal em secrets/" "$(grep -REn '(password|secret|token)[[:space:]]*[:=]' "$S")"
else
  h_pass "nenhum segredo literal em secrets/"
fi
grep -q '"kms:Sign", "kms:GetPublicKey"' "$S/aws-kms-key-policy.json" && ! grep -q 'kms:Decrypt\|kms:\*' "$S/aws-kms-key-policy.json" \
  && h_pass "política do KMS: gate só assina e lê a pública" || h_failed "política do KMS: gate só assina e lê a pública"
grep -q 'transit/export/\*"[[:space:]]*{ capabilities = \["deny"\] }' "$S/vault-policy-gate.hcl" && h_pass "Vault: export da chave negado" || h_failed "Vault: export da chave negado"
grep -q 'defaultMode: 0400' "$H_DIR/k8s/base/gate.yaml" && h_pass "Secrets montados como arquivo 0400" || h_failed "Secrets montados como arquivo 0400"
h_done
