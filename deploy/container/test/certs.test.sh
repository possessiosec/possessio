#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-CR01..CR07, ST-1147..ST-1149: certs.sh renova todos os certificados internos com a mesma chave, reinicia só quem
# precisa, estende e troca a CA, e units.sh leva o timer a quem só atualiza. Sem Docker: um stub registra as chamadas.
. "$(cd "$(dirname "$0")" && pwd)/../../hardening/test/lib.sh"
h_sandbox
E="$H_ROOT/deploy/container/certs.sh"
LAB="$H_DIR/mtls/lab-ca.sh"
mkdir -p "$H_TMP/bin"
cat >"$H_TMP/bin/docker" <<'STUB'
#!/bin/sh
echo "docker $*" >>"$STUB_LOG"
case "$1" in
  ps) case "$*" in
      *component=*) a="$*"; s=${a##*component=}; case " ${STUB_DOWN:-} " in *" $s "*) ;; *) echo "id-$s" ;; esac ;;
      *possessio-vault*) echo id-vault ;; esac; [ -z "${STUB_NODAEMON:-}" ] ;;
  inspect) case "$*" in *StartedAt*) echo "${STUB_STARTED:-2020-01-01T00:00:00.1Z}" ;;
      *) if [ "id-${STUB_SICK:-}" = "$4" ] && { [ -z "${STUB_SICK_ONCE:-}" ] || [ ! -e "$STUB_SICK_ONCE" ]; }; then echo "true unhealthy"; else echo "true healthy"; fi ;; esac ;;
  restart) [ "id-${STUB_SICK:-}" = "$2" ] && [ -n "${STUB_SICK_ONCE:-}" ] && { [ -e "$STUB_SICK_ONCE.1" ] && : >"$STUB_SICK_ONCE"; : >"$STUB_SICK_ONCE.1"; }; exit 0 ;;
esac
STUB
chmod +x "$H_TMP/bin/docker"
export PATH="$H_TMP/bin:$PATH" POSSESSIO_HOST_ROOT="$H_TMP/none" POSSESSIO_CERTS_WAIT=1
SVC="envoy waf csp egress gate redis postgres keycloak collector"
into() { rm -f "$2"; cp "$1" "$2"; chmod "$3" "$2"; }
fresh() { # fresh <nome> <dias dos certificados> <dias da CA>: host como o assistente deixa, com telemetria e Vault
  T="$H_TMP/$1"; mkdir -p "$T/etc/ca" "$T/sec" "$T/data/vault"; A="$T/etc/ca"; K="$T/etc/pki"
  POSSESSIO_CERT_DAYS=$2 POSSESSIO_CA_DAYS=$3 bash "$LAB" "$A" $SVC telemetry console vault >/dev/null 2>&1
  for s in $SVC console; do mkdir -p "$K/$s"; into "$A/$s/$s.crt" "$K/$s/$s.crt" 0644; into "$A/ca.crt" "$K/$s/ca.crt" 0644; done
  for s in envoy waf csp egress; do into "$A/$s/$s.key" "$K/$s/$s.key" 0440; done
  for s in gate redis collector postgres keycloak telemetry; do into "$A/$s/$s.key" "$T/sec/$s-tls.key" 0400; done
  into "$A/console/console.key" "$T/sec/console-telemetry.key" 0400; into "$A/telemetry/telemetry.crt" "$T/sec/telemetry-tls.crt" 0400
  into "$A/ca.crt" "$T/sec/telemetry-client-ca.crt" 0400; into "$A/ca.crt" "$K/envoy/device-ca.crt" 0644
  for f in vault.crt vault.key ca.crt; do into "$A/vault/$f" "$T/data/vault/$f" 0600; done
  rm -rf "$A/vault"
  export POSSESSIO_CONFIG_DIR="$T/etc" POSSESSIO_SECRETS_DIR="$T/sec" POSSESSIO_DATA_DIR="$T/data"
  : >"$STUB_LOG"
}
crt() { case "$1" in telemetry) echo "$T/sec/telemetry-tls.crt" ;; vault) echo "$T/data/vault/vault.crt" ;; *) echo "$K/$1/$1.crt" ;; esac; }
key() { case "$1" in telemetry) echo "$T/sec/telemetry-tls.key" ;; vault) echo "$T/data/vault/vault.key" ;; console) echo "$T/sec/console-telemetry.key" ;; envoy|waf|csp|egress) echo "$K/$1/$1.key" ;; *) echo "$T/sec/$1-tls.key" ;; esac; }
cacopy() { case "$1" in telemetry) echo "$T/sec/telemetry-client-ca.crt" ;; vault) echo "$T/data/vault/ca.crt" ;; *) echo "$K/$1/ca.crt" ;; esac; }
ALL="$SVC console telemetry vault"
fps() { for s in $ALL; do openssl x509 -in "$(crt "$s")" -noout -fingerprint -sha256; done; }
pin() { openssl x509 -in "$K/collector/collector.crt" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -r | cut -d' ' -f1; }
left() { openssl x509 -in "$1" -noout -checkend $(($2 * 86400)) >/dev/null; }
every() { # every <CA ou vazio para a cópia de cada um>: todos valem, casam com a chave e mantêm nome e usos
  for s in $ALL; do
    openssl verify -CAfile "${1:-$(cacopy "$s")}" "$(crt "$s")" >/dev/null 2>&1 || { echo "$s não verifica"; return 1; }
    [ "$(openssl x509 -in "$(crt "$s")" -noout -pubkey)" = "$(openssl pkey -in "$(key "$s")" -pubout)" ] || { echo "$s sem par"; return 1; }
    openssl x509 -in "$(crt "$s")" -noout -text >"$H_TMP/text"
    grep -q "DNS:$s, DNS:$s.possessio.svc, IP Address:127.0.0.1, URI:spiffe://example.org/possessio/$s" "$H_TMP/text" && grep -q 'TLS Web Client Authentication' "$H_TMP/text" && grep -q 'CA:FALSE' "$H_TMP/text" || { echo "$s perdeu nome ou uso"; return 1; }
  done
}
calls() { sed -n 's/^docker restart id-//p;s/^docker kill -s HUP id-/HUP /p' "$STUB_LOG" | tr '\n' ',' ; }

h_run sh "$E"; h_expect "sem comando mostra o uso" 2 "certs.sh renew"
# O openssl 3.0 (Ubuntu 22.04 e 24.04, Debian 12) não assina com a CA um certificado de outra: só um pedido (-req). Com um
# openssl mais novo a renovação passaria no teste e falharia no servidor.
grep -n 'openssl x509.* -CA ' "$E" | grep -v -- '-req' && h_failed "assinatura com a CA sem -req: não funciona no openssl 3.0" || h_pass "toda assinatura com a CA parte de um pedido (openssl 3.0)"
# openssl sem verify -no_check_time (LibreSSL do macOS): recusa clara, nunca "não é da CA interna".
mkdir -p "$H_TMP/libre"; real=$(command -v openssl)
printf '#!/bin/sh\n[ "$1 $2" = "verify -help" ] && { echo "usage: verify [-CAfile file] cert.pem"; exit 1; }\nexec "%s" "$@"\n' "$real" >"$H_TMP/libre/openssl"; chmod +x "$H_TMP/libre/openssl"
for c in check renew; do PATH="$H_TMP/libre:$PATH" h_run sh "$E" $c; h_expect "openssl sem -no_check_time: $c recusa" 1 "não tem verify -no_check_time"; done
# --- limiar ---
fresh a 31 3650; b=$(fps)
h_run sh "$E" renew; h_expect "31 dias: nada a fazer" 0
[ "$(fps)" = "$b" ] && [ -z "$(calls)" ] && h_pass "31 dias: nenhum certificado muda e nada reinicia" || h_failed "mexeu cedo" "$(calls)"
fresh b 29 3650; b=$(fps) p=$(pin) c=$(cat "$A/ca.crt")
stat_() { stat -c "$1" "$3" 2>/dev/null || stat -f "$2" "$3"; }
i=$(stat_ %i %i "$T/sec/telemetry-tls.crt") m=$(stat_ %a %Lp "$T/data/vault/vault.crt")
h_run sh "$E" renew; h_expect "29 dias: renova" 0 "certificado de postgres renovado"
r=1; for s in $ALL; do left "$(crt "$s")" 363 || r=0; done
[ "$r" = 1 ] && h_pass "todos os serviços ganham 365 dias" || h_failed "sobrou serviço sem renovar" "$H_OUT"
v=$(every "") && h_pass "todos verificam na CA que já estava em uso, com nome, usos e chave" || h_failed "certificado renovado inválido" "$v"
[ "$(pin)" = "$p" ] && h_pass "o pin do coletor não muda" || h_failed "pin mudou: os sensores recusariam o coletor"
[ "$(cat "$A/ca.crt")" = "$c" ] && h_pass "CA longe do fim fica como está" || h_failed "mexeu na CA"
[ "$(stat_ %i %i "$T/sec/telemetry-tls.crt")" = "$i" ] && [ "$(stat_ %a %Lp "$T/data/vault/vault.crt")" = "$m" ] && h_pass "segredo montado troca no mesmo inode; modos mantidos" || h_failed "inode ou modo"
[ "$(calls)" = "HUP postgres,HUP vault,redis,collector,keycloak,envoy," ] && h_pass "recarrega PostgreSQL e Vault, reinicia o resto, borda por último; WAF, CSP, gate, console e telemetria releem sozinhos" || h_failed "ordem de aplicação" "$(calls)"
: >"$STUB_LOG"; b=$(fps); h_run sh "$E" renew; h_expect "de novo" 0; [ "$(fps)" = "$b" ] && [ -z "$(calls)" ] && h_pass "não renova nem reinicia duas vezes" || h_failed "repetiu" "$(calls)"
# --- subida da pilha: arquivos antes, aplicação depois, só em quem não foi recriado ---
fresh c 29 3650; h_run sh "$E" renew --files; h_expect "renew --files" 0; [ -z "$(calls)" ] && h_pass "--files não reinicia nada" || h_failed "reiniciou" "$(calls)"
STUB_STARTED=2099-01-01T00:00:00Z h_run sh "$E" apply; h_expect "contêineres recriados" 0; [ -z "$(calls)" ] && h_pass "quem subiu depois da troca não reinicia" || h_failed "reiniciou à toa" "$(calls)"
fresh d 29 3650; STUB_NODAEMON=1 h_run sh "$E" renew; h_expect "motor fora do ar" 1 "fica pendente"
h_run sh "$E" check; h_expect "check mostra a pendência" 3 "ainda não aplicada"
h_run sh "$E" renew; h_expect "na próxima, aplica" 0; case "$(calls)" in *"envoy,"*) h_pass "a pendência não se perde" ;; *) h_failed "pendência perdida" "$(calls)" ;; esac
fresh e 29 3650; STUB_SICK=keycloak h_run sh "$E" renew; h_expect "serviço que não volta" 1 "keycloak não voltou"
case "$(calls)" in *envoy*) h_failed "reiniciou a borda com o keycloak fora" ;; *) h_pass "a borda não é tocada quando um serviço não volta e o certificado dela ainda vale" ;; esac
h_run sh "$E" apply; h_expect "retomada" 0; [ "$(calls | tr ',' '\n' | grep -c '^envoy$')" = 1 ] && h_pass "retoma do ponto em que parou" || h_failed "retomada" "$(calls)"
# A borda não pode vencer porque outro serviço não volta: com menos de 7 dias no certificado em memória, ela segue.
fresh e2 5 3650; STUB_SICK=keycloak h_run sh "$E" renew; h_expect "falha no meio com a borda perto do fim" 1 "keycloak não voltou"
case "$(calls)" in *keycloak,envoy,) h_pass "a borda reinicia mesmo depois da falha" ;; *) h_failed "borda ficou para vencer" "$(calls)" ;; esac
grep -q "^keycloak " "$A/.apply" && ! grep -q "^envoy " "$A/.apply" && [ ! -e "$K/envoy/envoy.crt.prev" ] && h_pass "só o que falhou fica pendente" || h_failed "pendências" "$(cat "$A/.apply")"
# --- certificado cortado e certificado de fora ---
fresh f 200 3650; head -c 90 "$K/redis/redis.crt" >"$H_TMP/x"; into "$H_TMP/x" "$K/redis/redis.crt" 0644
h_run sh "$E" renew; h_expect "certificado cortado é refeito" 0; v=$(every "") && h_pass "par inteiro de novo" || h_failed "par" "$v"
bash "$LAB" "$H_TMP/par" redis >/dev/null 2>&1; into "$H_TMP/par/redis/redis.key" "$T/sec/redis-tls.key" 0400
h_run sh "$E" renew; h_expect "chave de outra cópia: certificado refeito para ela" 0 "não casava"; v=$(every "") && h_pass "par casa e mantém o nome" || h_failed "par" "$v"
POSSESSIO_CERT_DAYS=5 bash "$LAB" "$H_TMP/outra" gate >/dev/null 2>&1; into "$H_TMP/outra/gate/gate.crt" "$K/gate/gate.crt" 0644; b=$(fps)
h_run sh "$E" renew; h_expect "certificado de outra CA: avisa" 1 "não é da CA interna"; [ "$(fps)" = "$b" ] && h_pass "e não troca" || h_failed "trocou certificado de fora"
fresh g 5 3650; mv "$A" "$T/fora"; h_run sh "$E" renew; h_expect "sem a CA do instalador: avisa" 1 "sem a CA interna"
# --- instalação de antes: CA de 365 dias vence junto ---
fresh h 20 20; at=$(($(date +%s) + 300 * 86400)); mkdir -p "$A/enroll"; p=$(pin)
openssl ecparam -name prime256v1 -genkey -noout -out "$A/enroll/enroll-ca.key"
openssl req -x509 -new -key "$A/enroll/enroll-ca.key" -sha256 -days 20 -subj /CN=enroll -addext "basicConstraints=critical,CA:TRUE" -out "$A/enroll/enroll-ca.crt" 2>/dev/null
into "$A/enroll/enroll-ca.crt" "$K/collector/enroll-ca.crt" 0644; into "$A/ca.crt" "$H_TMP/ca-antiga" 0644; bash "$LAB" "$A" sensor >/dev/null 2>&1
h_run sh "$E" renew; h_expect "CA perto do fim é estendida" 0 "mesma chave"
left "$A/ca.crt" 3640 && left "$K/collector/enroll-ca.crt" 1820 && h_pass "CA interna com 10 anos e CA de matrícula com 5" || h_failed "validade das CAs"
v=1; for s in $ALL; do openssl verify -attime "$at" -CAfile "$(cacopy "$s")" "$(crt "$s")" >/dev/null 2>&1 || v=$s; done
[ "$v" = 1 ] && h_pass "daqui a 300 dias todos ainda se aceitam" || h_failed "$v venceria"
v=$(every "$H_TMP/ca-antiga") && h_pass "quem ainda tem a CA antiga em memória aceita os novos" || h_failed "quebra durante a troca" "$v"
openssl verify -CAfile "$K/collector/ca.crt" "$A/sensor/sensor.crt" >/dev/null 2>&1 && [ "$(pin)" = "$p" ] && h_pass "sensor com certificado antigo segue aceito, mesmo pin" || h_failed "sensor recusado"
case "$(calls)" in *waf*envoy*) h_pass "CA nova: o WAF também reinicia" ;; *) h_failed "WAF ficou com a CA antiga" "$(calls)" ;; esac
# --- aviso de 90 dias ---
fresh i 200 91; h_run sh "$E" check; h_expect "CA com 91 dias: sem aviso" 0 "válida até"
fresh j 200 89; h_run sh "$E" check; h_expect "CA com 89 dias: avisa e diz o comando" 3 "rotate-ca --yes"
# --- troca da CA ---
b=$(fps); h_run sh "$E" rotate-ca; h_expect "sem --yes só explica" 2 "--yes"; [ "$(fps)" = "$b" ] && h_pass "sem --yes nada muda" || h_failed "mudou"
bash "$LAB" "$A" sensor >/dev/null 2>&1; p=$(pin); into "$A/ca.crt" "$H_TMP/ca-antiga" 0644
h_run sh "$E" rotate-ca --yes; h_expect "troca a CA" 0 "CA interna nova"
same() { [ "$(openssl x509 -in "$1" -noout -pubkey)" = "$(openssl x509 -in "$2" -noout -pubkey)" ]; }
same "$A/ca.crt" "$H_TMP/ca-antiga" && h_failed "a chave da CA é a mesma" || h_pass "chave da CA nova"
v=$(every "") && v=$(every "$A/ca.crt") && h_pass "todos reemitidos e aceitos pela CA nova" || h_failed "reemissão" "$v"
same "$K/envoy/device-ca.crt" "$A/ca.crt" && left "$A/ca.crt" 3640 && [ "$(pin)" = "$p" ] && h_pass "CA de 10 anos, pin do coletor igual" || h_failed "CA ou pin"
openssl verify -CAfile "$K/gate/ca.crt" "$A/sensor/sensor.crt" >/dev/null 2>&1 && h_failed "o gate ainda aceita a CA antiga" || h_pass "fora do coletor a CA antiga não vale mais"
[ "$(grep -c BEGIN "$K/collector/ca.crt")" = 2 ] && h_pass "o coletor aceita também a antiga (sensores emitidos à mão)" || h_failed "coletor sem a CA antiga"
[ "$(calls)" = "HUP postgres,HUP vault,redis,collector,keycloak,waf,csp,egress,gate,envoy," ] && h_pass "todos os serviços reiniciados, borda por último" || h_failed "aplicação" "$(calls)"
ls "$A"/old-*/ca.key >/dev/null 2>&1 && [ -z "$(find "$T" -name '.rotate*' -o -name '*.new' -o -name '.new.crt*')" ] && h_pass "cópia da CA anterior guardada, sem sobras" || h_failed "sobras" "$(find "$T" -name '.*')"
# segunda geração: o identificador da CA antiga no certificado não pode atrapalhar a próxima troca
rm -rf "$A"/old-*; h_run sh "$E" rotate-ca --yes --drop-old; h_expect "troca de novo, sem a antiga" 0; v=$(every "$A/ca.crt") && [ "$(grep -c BEGIN "$K/collector/ca.crt")" = 1 ] && h_pass "segunda troca vale e --drop-old tira a antiga" || h_failed "segunda troca" "$v"
b=$(fps)$(cat "$A/ca.key"); rm -rf "$A"/old-*; STUB_SICK=redis STUB_SICK_ONCE="$H_TMP/voltou" h_run sh "$E" rotate-ca --yes; h_expect "serviço que não volta desfaz a troca" 1 "CA anterior de volta"
[ "$(fps)$(cat "$A/ca.key")" = "$b" ] && v=$(every "") && h_pass "tudo como antes" || h_failed "volta incompleta" "$v"
[ ! -e "$A/.rotating" ] && h_pass "volta completa apaga o diário da troca" || h_failed "diário ficou depois da volta"
# Troca morta no meio (kill -9 em pontos diferentes): a próxima execução volta a CA anterior e todos se aceitam de novo.
cat >"$H_TMP/bin/date" <<'STUB'
#!/bin/sh
n=$(($(cat "$CRASH_N" 2>/dev/null || echo 0) + 1)); echo "$n" >"$CRASH_N"
if [ -n "${CRASH_AT:-}" ] && [ "$n" = "$CRASH_AT" ]; then
  p=$PPID
  for _ in 1 2 3 4; do c=$(ps -o command= -p "$p" 2>/dev/null) || break; q=$(ps -o ppid= -p "$p" | tr -d " ")
    case "$c" in *certs.test.sh*|*bash\ -c*) ;; *container/certs.sh*) kill -9 "$p" ;; esac; p=$q; done
  exit 1
fi
exec /bin/date "$@"
STUB
chmod +x "$H_TMP/bin/date"; export CRASH_N="$H_TMP/crash-n"
fresh k 200 3650; rm -f "$CRASH_N"; h_run sh "$E" rotate-ca --yes; total=$(cat "$CRASH_N"); rm -rf "$A"/old-*
crashed=0 bad=""
for at in 2 3 6 $((total / 3)) $((total / 2)) $((total - 6)) $((total - 2)); do
  fresh "k$at" 200 3650; b=$(fps)$(cat "$A/ca.key"); rm -f "$CRASH_N"
  CRASH_AT=$at sh "$E" rotate-ca --yes >/dev/null 2>&1 && continue
  crashed=$((crashed + 1))
  [ -e "$A/.rotating" ] || { bad="$bad $at:sem-diário"; continue; }
  sh "$E" check >"$H_TMP/chk" 2>&1; grep -q "troca da CA interrompida" "$H_TMP/chk" || bad="$bad $at:check"
  : >"$STUB_LOG"; sh "$E" renew >"$H_TMP/rec" 2>&1 || bad="$bad $at:renew"
  grep -q "voltando a CA anterior" "$H_TMP/rec" || bad="$bad $at:aviso"
  [ "$(fps)$(cat "$A/ca.key")" = "$b" ] && every "" >/dev/null && every "$A/ca.crt" >/dev/null || bad="$bad $at:estado"
  [ ! -e "$A/.rotating" ] && [ -z "$(find "$A" -name ".rotate.*")" ] || bad="$bad $at:sobras"
  sh "$E" check >/dev/null 2>&1 || bad="$bad $at:check-depois"
done
[ "$crashed" -ge 5 ] && [ -z "$bad" ] && h_pass "troca morta em $crashed pontos: volta à CA anterior, tudo se aceita, check limpo" || h_failed "queda no meio da troca ($crashed de total $total)" "$bad"
fresh k9 200 3650; rm -f "$CRASH_N"; CRASH_AT=6 sh "$E" rotate-ca --yes >/dev/null 2>&1; : >"$STUB_LOG"
h_run sh "$E" rotate-ca --yes; h_expect "rotate-ca depois de uma queda: volta, aplica e troca" 0 "CA interna nova"
v=$(every "") && v=$(every "$A/ca.crt") && h_pass "troca depois da queda vale em todos" || h_failed "troca depois da queda" "$v"
printf '/etc/passwd\n' >"$A/.rotating"; h_run sh "$E" renew; h_expect "diário com caminho estranho é recusado" 1 "caminho estranho"; rm -f "$A/.rotating"
rm -f "$H_TMP/bin/date"
# check acha cópia da CA desencontrada mesmo sem diário (troca à mão pela metade)
fresh k10 200 3650; bash "$LAB" "$H_TMP/outra" --ca-only >/dev/null 2>&1; into "$H_TMP/outra/ca.crt" "$K/redis/ca.crt" 0644
h_run sh "$E" check; h_expect "cópia de outra CA interna" 3 "redis confere com uma CA interna que não é a atual"
fresh k11 200 3650; bash "$LAB" "$H_TMP/outra2" redis >/dev/null 2>&1; into "$H_TMP/outra2/ca.crt" "$K/gate/ca.crt" 0644; into "$H_TMP/outra2/redis/redis.crt" "$K/redis/redis.crt" 0644
h_run sh "$E" check; h_expect "folha de outra CA interna" 3 "redis tem certificado de uma CA interna que não é a atual"
# --- units.sh: chega a quem só atualiza ---
U="$H_ROOT/deploy/container/units.sh"; H="$H_TMP/host"; D="$H/etc/systemd/system"; mkdir -p "$D"
printf '#!/bin/sh\necho "systemctl $*" >>"$STUB_LOG"\ncase "$1" in is-enabled) [ -e "$STUB_ENABLED" ] ;; enable) : >"$STUB_ENABLED" ;; esac\n' >"$H_TMP/bin/systemctl"; chmod +x "$H_TMP/bin/systemctl"
export STUB_ENABLED="$H_TMP/enabled" POSSESSIO_HOST_ROOT="$H"; unset POSSESSIO_DATA_DIR
h_run sh "$U" ensure; h_expect "host sem a unidade da pilha" 0; [ ! -e "$D/possessio-certs.timer" ] && h_pass "não instala nada em quem roda à mão" || h_failed "instalou"
: >"$D/possessio-stack.service"; : >"$D/possessio-telemetry-renew.timer"; : >"$D/possessio-telemetry-renew.service"; : >"$STUB_LOG"
h_run sh "$U" ensure; h_expect "instalação atualizada ganha as unidades" 0 "possessio-certs.timer"
[ -f "$D/possessio-certs.service" ] && [ -f "$D/possessio-tetragon-log.service" ] && [ -d "$H/srv/possessio/tetragon-log" ] && [ -f "$H/etc/logrotate.d/possessio-tetragon" ] && [ ! -e "$D/possessio-telemetry-renew.timer" ] \
  && h_pass "timer, cópia do Tetragon e giro; o nome antigo sai" || h_failed "unidades" "$(ls "$D")"
h_called "timer ligado" "systemctl enable --now --no-block possessio-certs.timer"; h_called "cópia do Tetragon ligada" "enable --now --no-block possessio-tetragon-log.service"
: >"$STUB_LOG"; h_run sh "$U" ensure; h_expect "de novo" 0; h_not_called "sem mudança não recarrega o systemd" "daemon-reload"; h_not_called "nem religa" "enable --now"
# BK-DH22, ST-1153: cópia da linha por pedido da borda para a história do aparelho; desligada, a cópia para e o resto vence
[ -f "$D/possessio-edge-log.service" ] && [ -d "$H/srv/possessio/edge-log" ] && grep -q '^/srv/possessio/edge-log/access.log' "$H/etc/logrotate.d/possessio-history" \
  && grep -qx 'e /srv/possessio/edge-log - - - 1d' "$H/etc/tmpfiles.d/possessio-history.conf" && h_pass "cópia da borda, giro e limpeza de um dia" || h_failed "história do aparelho nas unidades"
# F1: a trilha só a história poda (retenção assinada); o tmpfiles a cortaria sem registro e ela não subiria mais
! grep -q 'history' "$H/etc/tmpfiles.d/possessio-history.conf" && h_pass "trilha fora do tmpfiles" || h_failed "tmpfiles apaga a trilha" "$(cat "$H/etc/tmpfiles.d/possessio-history.conf")"
grep -q '^User=65532' "$D/possessio-edge-log.service" && ! grep -q '^AmbientCapabilities' "$D/possessio-edge-log.service" && h_pass "cópia sem root e sem capability" || h_failed "conta da cópia"
mkdir -p "$H/etc/possessio"; echo POSSESSIO_HISTORY=off >"$H/etc/possessio/host.env"; : >"$STUB_LOG"
h_run sh "$U" ensure; h_expect "história desligada" 0; h_called "a cópia para" "systemctl disable --now possessio-edge-log.service"; h_not_called "e não volta" "enable --now --no-block possessio-edge-log"
# BK-RSUP19: a subida nunca instala a ponte; desligado, uma já instalada para
grep -qx 'd /run/possessio 0750 root 65532' "$H/etc/tmpfiles.d/possessio-run.conf" && [ ! -e "$D/possessio-support-bridge.service" ] && h_pass "pasta do soquete na partida, sem ponte" || h_failed "suporte remoto nas unidades"
echo "[Unit]" >"$D/possessio-support-bridge.service"; : >"$STUB_LOG"; h_run sh "$U" ensure; h_not_called "ponte instalada pelo administrador fica" "possessio-support-bridge"
echo POSSESSIO_REMOTE_SUPPORT=off >>"$H/etc/possessio/host.env"; h_run sh "$U" ensure; h_called "desligado para a ponte" "systemctl disable --now possessio-support-bridge.service"
# F4: a pasta de dados e o host.env do operador valem como no Compose: o ambiente, depois o host.env
echo POSSESSIO_DATA_DIR=/dados/possessio >"$H/etc/possessio/host.env"; h_run sh "$U" ensure; h_expect "pasta de dados do host.env" 0
[ -d "$H/dados/possessio/edge-log" ] && [ -d "$H/dados/possessio/tetragon-log" ] && grep -qx 'e /dados/possessio/edge-log - - - 1d' "$H/etc/tmpfiles.d/possessio-history.conf" \
  && grep -q '>>/dados/possessio/edge-log/access.log' "$D/possessio-edge-log.service" && grep -qx 'ReadWritePaths=/dados/possessio/edge-log' "$D/possessio-edge-log.service" \
  && grep -qx 'Environment=POSSESSIO_DATA_DIR=/dados/possessio' "$D/possessio-tetragon-log.service" && grep -q '^/dados/possessio/edge-log/access.log' "$H/etc/logrotate.d/possessio-history" \
  && grep -q -- '-/dados/possessio/vault' "$D/possessio-certs.service" && ! grep -rq '/srv/possessio' "$D" "$H/etc/tmpfiles.d" "$H/etc/logrotate.d" \
  && h_pass "unidades, giro e limpeza na pasta de dados do host.env" || h_failed "pasta de dados ignorada" "$(grep -rl /srv/possessio "$D" "$H/etc" 2>&1)"
printf 'POSSESSIO_DATA_DIR=/outra\nPOSSESSIO_HISTORY=off\n' >"$H_TMP/he.env"; : >"$STUB_LOG"
POSSESSIO_HOST_ENV="$H_TMP/he.env" h_run sh "$U" ensure; h_expect "POSSESSIO_HOST_ENV de outro lugar" 0
grep -qx 'e /outra/edge-log - - - 1d' "$H/etc/tmpfiles.d/possessio-history.conf" && grep -qx "Environment=POSSESSIO_HOST_ENV=$H_TMP/he.env" "$D/possessio-certs.service" \
  && h_called "e a história desligada dele" "systemctl disable --now possessio-edge-log.service" && h_pass "host.env de POSSESSIO_HOST_ENV" || h_failed "POSSESSIO_HOST_ENV ignorado"
POSSESSIO_DATA_DIR='/x y' h_run sh "$U" ensure; h_expect "pasta de dados com espaço é recusada" 1 "POSSESSIO_DATA_DIR inválido"
# BK-OP55..OP58, ST-1180, ST-1182, ST-1184, ST-1185: agente de operação em quem só atualiza, sem ligar a atualização automática
P="$H/opt/possessio/1.0.0"; B="$H/usr/local/bin/possessio-ops"; J="$H/etc/possessio/ops.json"; OU="$D/possessio-ops.service"
: >"$H/etc/possessio/host.env"  # pasta de dados padrão aqui; a do operador vem no fim
sys() { case "$(uname -m)" in x86_64|amd64) echo amd64 ;; *) echo arm64 ;; esac; }
h_run sh "$U" ensure; h_expect "pacote sem o binário avisa" 0 "sem bin/possessio-ops-linux"; [ ! -e "$OU" ] && [ ! -e "$J" ] && h_pass "e não muda nada" || h_failed "unidade sem binário"
# Sem a guarda, ligar a atualização automática é recusado antes de escrever qualquer unidade (antes dizia "ligada").
: >"$STUB_LOG"; h_run sh "$U" auto-update; h_expect "auto-update sem o binário é recusado" 1 "não liga"
[ ! -e "$D/possessio-update-fetch.timer" ] && [ ! -e "$D/possessio-update-exec.path" ] && h_not_called "e não liga a busca" "possessio-update-fetch.timer"
mkdir -p "$P/bin"; echo v1 >"$P/bin/possessio-ops-linux-$(sys)"; ln -s 1.0.0 "$H/opt/possessio/current"
printf 'POSSESSIO_APPS=2\nPOSSESSIO_APP_1_HOST=loja.example.com\nPOSSESSIO_APP_2_HOST=rh.example.com\n' >"$H/etc/possessio/apps.env"
rm -f "$STUB_ENABLED"; : >"$STUB_LOG"; h_run sh "$U" ensure; h_expect "com o binário, o agente entra" 0 "possessio-ops.service"
h_called "e liga" "systemctl enable --now --no-block possessio-ops.service"; [ -x "$B" ] && [ -d "$H/srv/possessio/ops" ] && h_pass "binário do pacote e pasta do status" || h_failed "binário ou pasta"
grep -qx 'CapabilityBoundingSet=CAP_DAC_READ_SEARCH' "$OU" && grep -qx 'ReadWritePaths=/var/lib/possessio/ops /srv/possessio/ops' "$OU" && h_pass "só leitura fora das pastas dele; medindo, nem a das trocas" || h_failed "unidade" "$(cat "$OU")"
# Mesmo endurecimento das outras unidades do host, e mais: sem soquete local, sem dispositivo, sem chamada privilegiada.
ok=1; for l in NoNewPrivileges=yes ProtectSystem=strict ProtectHome=yes PrivateTmp=yes PrivateDevices=yes ProtectKernelTunables=yes \
  ProtectKernelModules=yes ProtectKernelLogs=yes ProtectControlGroups=yes ProtectClock=yes 'RestrictAddressFamilies=AF_INET AF_INET6' \
  RestrictNamespaces=yes RestrictSUIDSGID=yes MemoryDenyWriteExecute=yes SystemCallArchitectures=native 'SystemCallFilter=~@privileged @resources' AmbientCapabilities=; do
  grep -qxF -- "$l" "$OU" || { ok=0; echo "falta $l"; }
done >"$H_TMP/unit.miss"
[ "$ok" = 1 ] && [ ! -s "$H_TMP/unit.miss" ] && ! grep -Eq 'AF_UNIX|^User=0|^Capabilit.*(SYS_ADMIN|DAC_OVERRIDE)' "$OU" && [ "$(grep -c '^CapabilityBoundingSet=' "$OU")" = 1 ] \
  && h_pass "agente endurecido: só CAP_DAC_READ_SEARCH, rede só IP, sem dispositivo" || h_failed "endurecimento do agente" "$(cat "$H_TMP/unit.miss" "$OU")"
js() { python3 -I -c "import json,sys; d=json.load(open(sys.argv[1])); print(($1))" "$J" 2>&1; }
[ "$(js "'update' in d, d['measure_only'], len(d['kinds'])")" = "(False, True, 5)" ] && h_pass "só mede, sem guarda de atualização" || h_failed "ops.json" "$(cat "$J")"
[ "$(js "[(p['url'],p['connect'],p['accept_refusal']) for p in d['probes']]")" = "[('https://loja.example.com:8443/', '127.0.0.1:8443', True), ('https://rh.example.com:8443/', '127.0.0.1:8443', True)]" ] && h_pass "sondas na borda local, com o nome de cada aplicação" || h_failed "sondas" "$(js "d['probes']")"
: >"$STUB_LOG"; h_run sh "$U" ensure; h_not_called "sem mudança não reinicia" "restart"
# o que é do operador fica; a sonda gerada acompanha o apps.env
python3 -I - "$J" <<'PY'
import sys; p=sys.argv[1]; s=open(p).read(); open(p,'w').write(s.replace('"interval": "1m"','"interval": "2m"'))
PY
echo POSSESSIO_EDGE_CLIENT_IP=cloudflare >>"$H/etc/possessio/apps.env"; : >"$STUB_LOG"; h_run sh "$U" ensure
[ "$(js "d['interval'], d['probes'][0]['url'], 'connect' in d['probes'][0]")" = "('2m', 'https://loja.example.com/', False)" ] && h_pass "atrás de CDN a sonda faz o caminho público; o resto do arquivo fica" || h_failed "refresco" "$(cat "$J")"
h_called "configuração nova reinicia o agente" "systemctl restart --no-block possessio-ops.service"
# binário novo no meio de uma troca: o reinício espera
mkdir -p "$H/var/lib/possessio/update/switch"; : >"$H/var/lib/possessio/update/switch/request-1.json"; echo v2 >"$P/bin/possessio-ops-linux-$(sys)"; : >"$STUB_LOG"
h_run sh "$U" ensure; [ "$(cat "$B")" = v2 ] && h_not_called "troca em curso: a guarda não reinicia" "restart"
rm -f "$H/var/lib/possessio/update/switch/request-1.json"; h_run sh "$U" ensure; h_called "e reinicia na subida seguinte" "restart --no-block possessio-ops.service"
# ligar a atualização automática depois
: >"$STUB_LOG"; h_run sh "$U" auto-update; h_expect "auto-update depois da instalação" 0 "atualização automática ligada"
[ "$(js "d['update']['current']['version'], d['update']['strategy'], d['interval']")" = "('1.0.0', 'in-place', '2m')" ] && h_pass "guarda acrescentada ao ops.json do operador" || h_failed "seção update" "$(cat "$J")"
grep -qx 'ReadWritePaths=/var/lib/possessio/ops /srv/possessio/ops /var/lib/possessio/update' "$OU" && h_pass "com a guarda, escreve também na pasta das trocas" || h_failed "unidade com a guarda" "$(cat "$OU")"
h_called "busca e executor ligados" "systemctl enable --now possessio-update-fetch.timer possessio-update-exec.path"
b=$(cksum <"$J"); h_run sh "$U" ensure; [ "$(cksum <"$J")" = "$b" ] && h_pass "a subida seguinte não repete a seção" || h_failed "ops.json mudou"
printf '{"probes": [{"name":"app-1","role":"app","side":"stable","url":"https://x.example.com/saude"}, {"name":"minha"}],\n "kinds": {}}\n' >"$J"; b=$(cksum <"$J"); h_run sh "$U" ensure; [ "$(cksum <"$J")" = "$b" ] && h_pass "ops.json escrito à mão fica como está" || h_failed "ops.json do operador" "$(cat "$J")"
echo POSSESSIO_OPS=off >>"$H/etc/possessio/host.env"; : >"$STUB_LOG"; h_run sh "$U" ensure; h_expect "desligado avisa que a guarda também para" 0 "nenhuma versão é trocada"
h_called "desligado para o agente" "systemctl disable --now possessio-ops.service"
rm -f "$D/possessio-update-fetch.timer"; : >"$STUB_LOG"; h_run sh "$U" auto-update; h_expect "auto-update com POSSESSIO_OPS=off é recusado" 1 "POSSESSIO_OPS=off"
[ ! -e "$D/possessio-update-fetch.timer" ] && h_not_called "e não liga a busca" "enable --now possessio-update-fetch.timer"
# BK-OP55: a pasta do status e as pastas medidas seguem a pasta de dados do Compose, do host.env ou do POSSESSIO_HOST_ENV;
# antes a unidade gravava em /srv/possessio/ops e a console, montando ${POSSESSIO_DATA_DIR}/ops, ficava sem status.
opsdata() { # opsdata <pasta> <descrição>
  [ -d "$H$1/ops" ] && grep -qx "ExecStart=/usr/local/bin/possessio-ops run -config /etc/possessio/ops.json -status-dir $1/ops" "$OU" \
    && grep -qx "ReadWritePaths=/var/lib/possessio/ops $1/ops" "$OU" && ! grep -q /srv/possessio "$OU" \
    && [ "$(js "d['data_dir'], all(k['dir'].startswith('$1/') for k in d['kinds'].values()), len(d['kinds'])")" = "('$1', True, 5)" ] \
    && ! grep -q /srv/possessio "$J" && h_pass "$2" || h_failed "$2" "$(cat "$OU" "$J"; ls "$H$1" 2>&1)"
}
printf 'POSSESSIO_DATA_DIR=/dados/possessio\n' >"$H/etc/possessio/host.env"; rm -f "$J" "$OU"; : >"$STUB_LOG"
h_run sh "$U" ensure; h_expect "agente com a pasta de dados do host.env" 0 "possessio-ops.service"; opsdata /dados/possessio "status, escrita e tipos medidos na pasta de dados do host.env"
printf 'POSSESSIO_DATA_DIR=/outra/pasta\n' >"$H_TMP/he-ops.env"; rm -f "$J"; : >"$STUB_LOG"
POSSESSIO_HOST_ENV="$H_TMP/he-ops.env" h_run sh "$U" ensure; h_expect "agente com POSSESSIO_HOST_ENV" 0; opsdata /outra/pasta "idem com o host.env de POSSESSIO_HOST_ENV, e a unidade troca"
h_called "unidade nova reinicia o agente" "restart --no-block possessio-ops.service"
rm -f "$J"; POSSESSIO_DATA_DIR=/do/ambiente POSSESSIO_HOST_ENV="$H_TMP/he-ops.env" h_run sh "$U" ensure; opsdata /do/ambiente "o ambiente vence o host.env"
mkdir -p "$H_TMP/so"; printf 'POSSESSIO_DATA_DIR=/so/dados\n' >"$H_TMP/so/host.env"
env -u POSSESSIO_DATA_DIR -u POSSESSIO_HOST_ENV sh "$H_ROOT/deploy/container/update.sh" ops-config "$H_TMP/so/ops.json" >/dev/null 2>&1
grep -q '"data_dir": "/so/dados"' "$H_TMP/so/ops.json" && grep -q '"dir":"/so/dados/waf-log"' "$H_TMP/so/ops.json" && ! grep -q /srv/possessio "$H_TMP/so/ops.json" \
  && h_pass "ops-config sozinho lê a pasta de dados do host.env ao lado" || h_failed "ops-config sem o host.env" "$(cat "$H_TMP/so/ops.json" 2>&1)"
h_run env POSSESSIO_DATA_DIR='/a b' sh "$H_ROOT/deploy/container/update.sh" ops-config "$H_TMP/ops-x.json"; h_expect "ops-config recusa pasta de dados com espaço" 1 "POSSESSIO_DATA_DIR inválido"
[ ! -e "$H_TMP/ops-x.json" ] && h_pass "e não escreve o ops.json" || h_failed "ops.json com pasta inválida"
# BK-CO37: list diz nome, tipo e validade à console; nunca caminho, chave nem o que não existe
fresh lista 200 3000
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 40 -subj /CN=loja.example.com -keyout "$H_TMP/x.key" -out "$K/envoy/edge.crt" >/dev/null 2>&1
h_run "$E" list; h_expect "list" 0 "certificate name=gate kind=service self_signed=no not_after="
printf '%s\n' "$H_OUT" | grep -q 'name=edge-public kind=public self_signed=yes ' && printf '%s\n' "$H_OUT" | grep -q 'name=internal-ca kind=ca ' \
  && h_pass "borda autoassinada e CA interna na lista" || h_failed "lista" "$H_OUT"
printf '%s\n' "$H_OUT" | grep -qE "$T|\.key|devices-ca" && h_failed "caminho, chave ou CA inexistente na lista" "$H_OUT" || h_pass "sem caminho, chave nem CA de aparelhos que não existe"
echo lixo >"$K/waf/waf.crt"; h_run "$E" list; h_expect "certificado ilegível é dito" 0 "certificate name=waf kind=service unreadable"
h_done
