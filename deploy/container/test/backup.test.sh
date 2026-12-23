#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# S-0072 BK-BKP13..BKP18, ST-1134, ST-1137, ST-1138: backup.sh e a parte do install.sh que o liga, com o possessio-ops
# compilado daqui, pastas temporárias e systemctl, docker e pilha falsos. Sem rede, sem Docker.
. "$(dirname "$0")/../../hardening/test/lib.sh"
SH=$(command -v "${SH:-sh}")
T=$(mktemp -d "${TMPDIR:-/tmp}/possessio-backup.XXXXXX"); T=$(cd "$T" && pwd -P)
trap 'rm -rf "$T"' EXIT
export STUB_LOG="$T/calls.log"
ARCH=$(uname -m); case "$ARCH" in x86_64|amd64) ARCH=amd64 ;; aarch64|arm64) ARCH=arm64 ;; esac

# Pacote de teste no lugar em que o instalador o põe, com o binário.
B="$T/opt/possessio/1.2.3"
mkdir -p "$B/bin" "$B/deploy" "$T/bin" "$T/sd" "$T/root"
cp -R "$H_ROOT/deploy/container" "$H_ROOT/deploy/hardening" "$B/deploy/"
echo POSSESSIO_VERSION=1.2.3 >"$B/release.env"
(cd "$H_ROOT/go" && CGO_ENABLED=0 go build -o "$B/bin/possessio-ops-linux-$ARCH" ./cmd/possessio-ops) || { h_failed "possessio-ops compila"; exit 1; }
printf '#!/bin/sh\necho "$(basename "$0") $*" >>"$STUB_LOG"\n' >"$T/bin/systemctl"; 
# docker falso: um banco de pé, que recusa a carga quando existe $STUB_LOG.fail-db e some com $STUB_LOG.no-db.
cat >"$T/bin/docker" <<'D'
#!/bin/sh
echo "docker $*" >>"$STUB_LOG"
case "$1" in
  ps) case "$*" in *possessio-vault*) echo cafe ;; *) [ -e "$STUB_LOG.no-db" ] || echo 0123456789abcdef0123456789abcdef ;; esac ;;
  exec) case "$*" in
    *"SELECT datname"*) echo possessio ;;
    *query_to_xml*) [ -e "$STUB_LOG.empty-db" ] && echo 0 || echo 1 ;;
    *"SELECT count"*) echo 1 ;;
    *pg_dumpall*) echo 'CREATE ROLE possessio_gate;' ;;
    *pg_dump*) printf 'COPY d (id) FROM stdin;\n'; cat "$STUB_LOG.db"; echo '\.' ;;
    *" -1 "*) cat >"$STUB_LOG.in"; case "$*" in *"-d postgres"*) exit 0 ;; esac
      [ -s "$POSSESSIO_CONFIG_DIR/.restore-half" ] && : >"$STUB_LOG.marca-na-carga"
      [ ! -e "$STUB_LOG.fail-db" ] || exit 3; grep DEV "$STUB_LOG.in" >"$STUB_LOG.db"
      # arquivo virado pasta não vazia: nem root troca por cima, então a volta falha também como root (CI)
      [ ! -e "$STUB_LOG.half-db" ] || { : >"$STUB_LOG.fail-db"; h=$(cat "$STUB_LOG.half-db"); mv "$h" "$h.lado"; mkdir "$h"; : >"$h/x"; } ;;
  esac ;;
esac
D
echo DEV-1 >"$STUB_LOG.db"
printf '#!/bin/sh\necho "stack $1" >>"$STUB_LOG"\n[ ! -e "$STUB_LOG.fail-$1" ]\n' >"$T/bin/stack"
chmod +x "$T/bin"/*

b() { H_OUT=$(env PATH="$T/bin:$PATH" POSSESSIO_BACKUP_TEST=1 POSSESSIO_HOST_ENV="$T/etc/host.env" POSSESSIO_CONFIG_DIR="$T/etc" \
  POSSESSIO_DATA_DIR="$T/srv" POSSESSIO_SYSTEMD_DIR="$T/sd" POSSESSIO_INSTALL_STATE="$T/inst" POSSESSIO_BACKUP_RECOVERY_OUT="$T/root/rec.key" \
  POSSESSIO_BACKUP_STACK="$T/bin/stack" POSSESSIO_BACKUP_OPS_ARGS="-group -1 -no-chown" "$SH" "$B/deploy/container/backup.sh" "$@" 2>&1); H_RC=$?; }
copies() { find "$T/srv/backup" -name 'possessio-config-*.pbk' | wc -l | tr -d ' '; }
newest() { find "$T/srv/backup" -name 'possessio-config-*.pbk' | sort | tail -1; }

mkdir -p "$T/etc/secrets" "$T/etc/ca" "$T/srv/console" "$T/srv/vault" "$T/inst"
echo POSSESSIO_LSM=apparmor >"$T/etc/host.env"; echo original >"$T/etc/apps.env"; echo ca-velha >"$T/etc/ca/ca.crt"
echo segredo-de-teste >"$T/etc/secrets/redis-password"; chmod 0400 "$T/etc/secrets/redis-password"

echo "== agenda e chave"
b run --scheduled; h_expect "sem chaves, o timer falha em vez de criar chave escondida" 1 "keys"
b init; h_expect "init cria as chaves antes de haver timer ou banco (BK-BKP30)" 0 "rec.key"
[ ! -e "$T/sd/possessio-backup.timer" ] && [ -f "$T/etc/backup/server.keys" ] || h_failed "init"
b enable; h_expect "enable cria as chaves e liga o timer" 0 "rec.key"
S="$T/sd/possessio-backup.service"
grep -qx 'ExecStart=/opt/possessio/current/deploy/container/backup.sh run --scheduled' "$S" && grep -qx 'OnCalendar=hourly' "$T/sd/possessio-backup.timer" \
  && grep -qx 'Persistent=true' "$T/sd/possessio-backup.timer" && grep -q '^systemctl enable --now possessio-backup.timer' "$STUB_LOG" \
  && h_pass "timer de hora em hora, pela versão em uso" || h_failed "unidades" "$(cat "$S" "$STUB_LOG")"
for l in PrivateNetwork=yes NoNewPrivileges=yes ProtectSystem=full ProtectHome=read-only; do grep -qx "$l" "$S" || h_failed "unidade sem $l"; done
if command -v systemd-analyze >/dev/null 2>&1; then
  sed "s|^ExecStart=.*|ExecStart=/bin/true|" "$S" >"$T/check.service"
  systemd-analyze verify "$T/check.service" >"$T/an" 2>&1; grep -q 'check.service:' "$T/an" && h_failed "systemd recusa a unidade" "$(cat "$T/an")" || h_pass "systemd aceita a unidade"
fi
[ "$(stat -c %a "$T/root/rec.key" 2>/dev/null || stat -f %Lp "$T/root/rec.key")" = 400 ] && h_pass "chave de recuperação 0400" || h_failed "modo da chave"
cp "$T/root/rec.key" "$T/cofre.key"
b run; h_expect "run faz uma cópia e lembra da chave" 0 "key-saved"
[ "$(copies)" = 2 ] && h_pass "a primeira cópia sai com as chaves e run faz outra na hora" || h_failed "duas cópias" "$(copies)"
b run --scheduled; h_expect "nada mudou: nenhuma cópia nova" 0 "nada mudou"
grep -rqa 'segredo-de-teste\|ca-velha' "$T/srv/backup" && h_failed "segredo legível na cópia" || h_pass "cópia não mostra segredo nem configuração"
H_OUT=$(printf 'POSSESSIO-RECOVERY-1-ERRADA\n' | POSSESSIO_BACKUP_TEST=1 POSSESSIO_CONFIG_DIR="$T/etc" POSSESSIO_DATA_DIR="$T/srv" POSSESSIO_INSTALL_STATE="$T/inst" POSSESSIO_BACKUP_RECOVERY_OUT="$T/root/rec.key" "$SH" "$B/deploy/container/backup.sh" key-saved 2>&1); H_RC=$?
h_expect "chave errada não apaga o arquivo (ST-1134)" 1
[ -f "$T/root/rec.key" ] || h_failed "chave apagada com resposta errada"
b status; h_expect "status avisa que a chave está no servidor" 0 "key_on_server"
b key-saved <"$T/cofre.key"; h_expect "chave certa: sai do servidor (ST-1134)" 0 "confere"
[ ! -e "$T/root/rec.key" ] && h_pass "arquivo da chave apagado" || h_failed "chave ainda no servidor"

echo "== ajustes"
b settings EVERY_HOURS=12 KEEP_DAILY=7; h_expect "ajustes aceitos" 0 "gravados"
grep -qx POSSESSIO_BACKUP_EVERY_HOURS=12 "$T/etc/backup.env" && h_pass "backup.env gravado" || h_failed "backup.env" "$(cat "$T/etc/backup.env")"
b settings KEEP_RECENT=0; h_expect "retenção que apagaria tudo é recusada" 1 "nada mudou"
grep -q KEEP_RECENT "$T/etc/backup.env" && h_failed "ajuste recusado ficou no arquivo" || h_pass "arquivo voltou ao anterior"
b settings 'COPY_DIR=/x;id'; h_expect "valor com ; recusado" 2 "inválido"
b settings OUTRA=1; h_expect "chave desconhecida recusada" 2 "desconhecida"
mkdir -p "$T/mesmo-disco"; b settings COPY_DIR="$T/mesmo-disco"; h_expect "segunda pasta no mesmo disco recusada" 1 "same_disk"

echo "== restauração"
b run; good=$(newest)
b verify "$T/cofre.key" "$good"; h_expect "verify confere" 0 "conferem"
b restore "$T/cofre.key" "$good"; h_expect "sem terminal e sem --yes não grava" 1 "sem terminal"
sleep 1; echo estragado >"$T/etc/apps.env"; echo ca-nova >"$T/etc/ca/ca.crt"; echo ca-nova >"$T/srv/vault/ca.crt"; echo x >"$T/srv/vault/vault.crt"; : >"$STUB_LOG"
n=$(copies); b restore "$T/cofre.key" "$good" --yes; h_expect "restaura" 0 "restaurado"
[ "$(cat "$T/etc/apps.env")" = original ] && [ "$(cat "$T/etc/ca/ca.crt")" = ca-velha ] && h_pass "arquivos voltaram" || h_failed "conteúdo restaurado"
[ "$(copies)" = $((n + 1)) ] && h_pass "estado anterior virou uma cópia" || h_failed "sem cópia do estado anterior" "$H_OUT"
[ "$(grep '^stack' "$STUB_LOG" | tr '\n' ' ')" = "stack down stack up " ] && h_pass "pilha parada antes e ligada depois" || h_failed "ordem da pilha" "$(cat "$STUB_LOG")"
[ ! -e "$T/srv/vault/vault.crt" ] && h_pass "certificado do Vault local de outra CA sai" || h_failed "vault.crt velho ficou"
undo=$(newest); b restore "$T/cofre.key" "$undo" --yes; h_expect "desfaz a restauração (ST-1137)" 0
[ "$(cat "$T/etc/apps.env")" = estragado ] && h_pass "voltou ao estado de antes" || h_failed "desfazer"

# Inverte os bits do byte 900: gravar um byte fixo deixava a cópia igual quando ele já era esse (1 em 256).
cp "$good" "$T/mexido.pbk"; o=$(od -An -tu1 -j900 -N1 "$good" | tr -d ' ')
printf '%b' "\\0$(printf '%03o' $((o ^ 255)))" | dd of="$T/mexido.pbk" bs=1 seek=900 conv=notrunc 2>/dev/null; : >"$STUB_LOG"
cmp -s "$good" "$T/mexido.pbk" && h_failed "a adulteração não mudou a cópia" || h_pass "cópia adulterada difere da original"
b restore "$T/cofre.key" "$T/mexido.pbk" --yes; h_expect "cópia adulterada: nada gravado" 1 "nada foi gravado"
grep -q '^stack' "$STUB_LOG" && h_failed "parou a pilha por uma cópia adulterada" || h_pass "pilha não é tocada"
: >"$STUB_LOG.fail-down"; b restore "$T/cofre.key" "$good" --yes; h_expect "pilha que não para: nada gravado" 1 "nada foi gravado"
[ "$(cat "$T/etc/apps.env")" = estragado ] && h_pass "arquivos intactos" || h_failed "gravou com a pilha de pé"
rm -f "$STUB_LOG.fail-down"
echo POSSESSIO_VERSION=2.0.0 >"$B/release.env"
b restore "$T/cofre.key" "$good" --yes; h_expect "cópia de outra versão recusada" 1 "another version"
b restore "$T/cofre.key" "$good" --yes --other-version; h_expect "outra versão só por pedido" 0 "restaurado"
echo POSSESSIO_VERSION=1.2.3 >"$B/release.env"

echo "== banco, Vault, trilha e logs"
echo raiz-1 >"$T/srv/vault/init.json"; echo linha-1 >"$T/srv/console/audit.txt"; mkdir -p "$T/srv/gate-log" "$T/srv/waf-log"
echo decisao-1 >"$T/srv/gate-log/decisions.log"; echo waf-1 >"$T/srv/waf-log/waf.log"
sleep 1; b run; h_expect "run com todas as partes" 0; full=$(newest)
b status; h_expect "status mostra cada parte" 0 "db     em dia"
echo DEV-2 >"$STUB_LOG.db"; echo raiz-2 >"$T/srv/vault/init.json"; echo decisao-2 >>"$T/srv/gate-log/decisions.log"
sleep 1; b restore "$T/cofre.key" "$full" --yes; h_expect "nesta máquina o banco e o Vault ficam (ST-1140)" 0 "--with-data"
[ "$(cat "$STUB_LOG.db" "$T/srv/vault/init.json" | tr '\n' ' ')" = "DEV-2 raiz-2 " ] && h_pass "banco e Vault daqui intactos" || h_failed "trocou dados em uso"
: >"$STUB_LOG.fail-db"; : >"$STUB_LOG"; echo antes >"$T/etc/apps.env"
sleep 1; b restore "$T/cofre.key" "$full" --yes --with-data; h_expect "banco que recusa: nada gravado" 1 "nada foi gravado"
[ "$(cat "$T/etc/apps.env")" = antes ] && [ "$(grep '^stack' "$STUB_LOG" | tr '\n' ' ')" = "stack quiet stack up " ] && h_pass "arquivos intactos e pilha de volta" || h_failed "recusa do banco" "$(cat "$STUB_LOG")"
rm -f "$STUB_LOG.fail-db"; : >"$STUB_LOG.no-db"
sleep 1; b restore "$T/cofre.key" "$full" --yes --with-data; h_expect "sem copiar o banco de agora, não troca" 1 "nada foi gravado"
b run; h_expect "banco fora do ar: copia o resto e avisa (ST-1141)" 3 "db NÃO foi copiado"
rm -f "$STUB_LOG.no-db"; : >"$STUB_LOG"
rm -f "$STUB_LOG.marca-na-carga"
sleep 1; b restore "$T/cofre.key" "$full" --yes --with-data; h_expect "com --with-data o banco e o Vault voltam" 0 "banco possessio carregado"
# SIGKILL no meio da carga não deixa marca nenhuma se ela só vier depois: o diário existe durante a carga e some no fim.
[ -e "$STUB_LOG.marca-na-carga" ] && [ ! -e "$T/etc/.restore-half" ] && h_pass "marca gravada antes da carga, apagada no sucesso" || h_failed "marca da carga" "$(ls -a "$T/etc")"
[ "$(cat "$STUB_LOG.db" "$T/srv/vault/init.json" | tr '\n' ' ')" = "DEV-1 raiz-1 " ] && h_pass "banco e Vault da cópia" || h_failed "dados não voltaram" "$(cat "$STUB_LOG.db" "$T/srv/vault/init.json")"
[ "$(grep -E '^stack|^docker stop' "$STUB_LOG" | tr '\n' ' ')" = "stack quiet docker stop possessio-vault stack down stack up " ] && h_pass "serviços e Vault param, o banco recebe e tudo sobe" || h_failed "ordem" "$(cat "$STUB_LOG")"
echo DEV-3 >"$STUB_LOG.db"; : >"$STUB_LOG.empty-db"
b restore "$T/cofre.key" "$full" --without-data --yes; [ "$(cat "$STUB_LOG.db")" = DEV-3 ] && h_pass "--without-data não mexe no banco" || h_failed "--without-data"
sleep 1; b restore "$T/cofre.key" "$full" --yes; h_expect "banco vazio nesta máquina: avisa e diz o comando" 0 "restore $T/cofre.key $full --with-data"
[ "$(cat "$STUB_LOG.db")" = DEV-3 ] && h_pass "banco vazio não volta sem pedido explícito" || h_failed "banco vazio voltou sozinho"; rm -f "$STUB_LOG.empty-db"
# Falha que se desfaz por inteiro também tira a marca: a pilha sobe de novo.
: >"$STUB_LOG.fail-db"; sleep 1; b restore "$T/cofre.key" "$full" --yes --with-data; h_expect "carga recusada e desfeita" 1 "foi desfeita"
[ ! -e "$T/etc/.restore-half" ] && h_pass "desfeita por inteiro, sem marca" || h_failed "marca depois do desfazer"; rm -f "$STUB_LOG.fail-db"
echo antes >"$T/etc/apps.env"; echo "$T/etc/apps.env" >"$STUB_LOG.half-db"; : >"$STUB_LOG"
sleep 1; b restore "$T/cofre.key" "$full" --yes --with-data; h_expect "falha que não se desfaz (ST-1137)" 1 "fica PARADA"
grep -qx 'stack up' "$STUB_LOG" && h_failed "subiu com banco e senhas desencontrados" || h_pass "pilha não sobe pela metade"
[ -s "$T/etc/.restore-half" ] && h_pass "marca da restauração pela metade, para o start.sh" || h_failed "sem marca" "$(ls -a "$T/etc")"
rm -rf "$T/etc/apps.env"; mv "$T/etc/apps.env.lado" "$T/etc/apps.env"; rm -f "$STUB_LOG.half-db" "$STUB_LOG.fail-db"
sleep 1; b restore "$T/cofre.key" "$full" --yes --with-data; h_expect "repetir o comando conserta" 0 "restaurado"
[ ! -e "$T/etc/.restore-half" ] && h_pass "restauração completa tira a marca" || h_failed "marca ficou"
b logs "$T/cofre.key" "$T/trilha"; h_expect "logs junta a trilha" 0 "gate-log/decisions.log"
[ "$(cat "$T"/trilha/gate-log/*)" = "$(printf 'decisao-1\ndecisao-2')" ] && h_pass "trilha inteira" || h_failed "trilha" "$(cat "$T"/trilha/gate-log/*)"
b logs "$T/cofre.key" "$T/waf" logs; h_expect "logs junta os logs do WAF" 0 "waf-log/waf.log"
b logs "$T/cofre.key" "$T/trilha"; h_expect "pasta que já existe não é sobrescrita" 1
b settings LOGS=off AUDIT_DAYS=500; h_expect "liga e desliga por parte" 0 "gravados"
b status; h_expect "parte desligada aparece" 0 "logs   desligado"
b settings DATABASE=talvez; h_expect "valor que não é on nem off" 2 "on ou off"
b settings AUDIT_DAYS=399; h_expect "trilha por menos de 400 dias recusada" 1 "nada mudou"

echo "== troca de chave"
b new-key; h_expect "new-key" 0 "guarde as duas"
b verify "$T/root/rec.key" "$(newest)"; h_expect "cópia nova abre com a chave nova" 0
b verify "$T/cofre.key" "$(newest)"; h_expect "cópia nova não abre com a antiga" 1
b verify "$T/cofre.key" "$good"; h_expect "cópia antiga abre com a antiga" 0
b new-key; h_expect "segunda troca com a chave ainda aqui é recusada" 1 "ainda está"
b disable; h_expect "disable" 0
[ ! -e "$T/sd/possessio-backup.timer" ] && [ "$(copies)" -ge 3 ] && h_pass "disable mantém as cópias" || h_failed "disable"
b; h_expect "sem comando é erro de uso" 2 "restore CHAVE"

echo "== binário"
rm -f "$B/bin/"*; printf '#!/bin/sh\necho "uso: possessio-ops run" >&2; exit 2\n' >"$T/velho"; chmod +x "$T/velho"
H_OUT=$(POSSESSIO_OPS_BIN="$T/velho" POSSESSIO_BACKUP_TEST=1 POSSESSIO_CONFIG_DIR="$T/etc" POSSESSIO_DATA_DIR="$T/srv" PATH="$T/bin:$PATH" "$SH" "$B/deploy/container/backup.sh" run 2>&1); H_RC=$?
h_expect "possessio-ops de versão anterior não serve (ST-1138)" 1 "instalador desta versão"

printf '%s: %d/%d\n' "$(basename "$0")" $((H_COUNT - H_FAILS)) "$H_COUNT"
[ "$H_FAILS" -eq 0 ]
