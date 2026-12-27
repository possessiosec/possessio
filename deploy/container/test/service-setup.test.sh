#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-DH21, BK-DH22, ST-1151, ST-1152: service-setup.sh cria uma vez as chaves e a configuração da história do aparelho, não
# troca o que existe, guarda a trilha quando a chave muda e, sem como criar, diz o que falta. Docker por stub.
. "$(cd "$(dirname "$0")" && pwd)/../../hardening/test/lib.sh"
h_sandbox
E="$H_ROOT/deploy/container/service-setup.sh"
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
fresh() { T="$H_TMP/$1"; mkdir -p "$T/etc" "$T/sec" "$T/data"; export POSSESSIO_CONFIG_DIR="$T/etc" POSSESSIO_SECRETS_DIR="$T/sec" POSSESSIO_DATA_DIR="$T/data"; }
sum() { (cd "$T" && find sec etc -type f -exec openssl dgst -sha256 -r {} + | sort); }
POSSESSIO_TELEMETRY_OWNER=$(id -u):$(id -g)
export POSSESSIO_HOST_ROOT=1 POSSESSIO_TELEMETRY_OWNER STUB_TELEMETRY=1
IMG=registry.example.com/possessio/telemetry@sha256:2222222222222222222222222222222222222222222222222222222222222222
CP="$H_DIR/compose/compose.production.yaml"

h_run sh "$E"; h_expect "sem comando mostra o uso" 2 "service-setup.sh ensure history"
h_run sh "$E" ensure outro; h_expect "serviço desconhecido é recusado" 2
fresh a
h_run sh "$E" ensure history; h_expect "sem imagem por digest não fica pronto" 1 "history-signing.key"
POSSESSIO_TELEMETRY_IMAGE=registry.example.com/possessio/telemetry:latest h_run sh "$E" ensure history; h_expect "imagem por tag é recusada" 1 "por digest"
h_not_called "nada roda com a imagem por tag" "possessio-history"
export POSSESSIO_TELEMETRY_IMAGE=$IMG
h_run sh "$E" ensure history; h_expect "ensure com a imagem verificada" 0 "história do aparelho preparada"
h_called "chaves: sem rede, sem capability, sem root" "run --rm --pull never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user $(id -u):$(id -g)"
for f in history-keyring history-signing.key; do [ -s "$T/sec/$f" ] && [ "$(mode "$T/sec/$f")" = 400 ] && h_pass "$f 0400" || h_failed "$f 0400 e preenchido"; done
[ -z "$(find "$T/sec" -name '.*' -type f)$(find "$T/sec" -name '.history*')" ] && h_pass "sem temporário com chave para trás" || h_failed "sobrou temporário" "$(ls -la "$T/sec")"
for d in history history/requests history-events edge-log; do [ "$(mode "$T/data/$d")" = 700 ] || h_failed "pasta $d 0700"; done; h_pass "pastas 0700"
J="$T/etc/history/history.json"
grep -q PRIVATE "$J" "$T/etc/history/signing.pub.pem" && h_failed "chave fora dos segredos" || h_pass "só a pública e caminhos fora dos segredos"
# Todo caminho do history.json existe no contêiner: segredo declarado ou volume do serviço, e o log vem só leitura.
sv=$(awk '/^  history:$/ {f=1; next} f && /^  [a-z]|^[a-z]/ {exit} f' "$CP"); lack=""
for p in $(grep -oE '"/[^"]*"' "$J" | tr -d '"'); do
  case "$p" in
    /run/secrets/*) printf '%s\n' "$sv" | grep -q "secrets: .*${p#/run/secrets/}" || lack="$lack $p" ;;
    /var/lib/possessio-history) printf '%s\n' "$sv" | grep -q ":$p\$" || lack="$lack $p" ;;
    /var/log/possessio-history/*) printf '%s\n' "$sv" | grep -q ":${p%/*}\$" || lack="$lack $p" ;;
    *) printf '%s\n' "$sv" | grep -q ":${p%/*}:ro\$" || lack="$lack $p" ;;
  esac
done
[ -n "$sv" ] && [ -z "$lack" ] && h_pass "caminhos do history.json montados no compose" || h_failed "caminhos sem montagem:$lack"
printf '%s\n' "$sv" | grep -q 'network_mode: none' && ! printf '%s\n' "$sv" | grep -q 'ports:\|networks:' && h_pass "história sem rede" || h_failed "história com rede"
s0=$(sum); : >"$STUB_LOG"
h_run sh "$E" ensure history; h_expect "de novo não refaz nada" 0
[ "$(sum)" = "$s0" ] && h_pass "chaves e configuração intactas" || h_failed "ensure trocou arquivo"
h_not_called "imagem não roda de novo" "possessio-history"
# configuração do operador fica; chave de assinatura perdida: a trilha antiga é guardada, nunca apagada
sed 's/"max_disk_bytes": [0-9]*/"max_disk_bytes": 99/' "$J" >"$J.n" && mv "$J.n" "$J"
mkdir -p "$T/data/history/trail"; echo linha >"$T/data/history/trail/history-000001.log"; k=$(cat "$T/sec/history-keyring"); kid=$(grep signing_key_id "$J")
rm -f "$T/sec/history-signing.key"
h_run sh "$E" ensure history; h_expect "chave de assinatura perdida: gera outra" 0 "guardada em"
grep -q linha "$T"/data/history.*/trail/history-000001.log && [ ! -e "$T/data/history/trail" ] && [ -d "$T/data/history/requests" ] && h_pass "trilha antiga guardada ao lado" || h_failed "trilha antiga" "$(find "$T/data")"
[ "$(cat "$T/sec/history-keyring")" = "$k" ] && h_pass "chave dos pseudônimos é a mesma" || h_failed "chave dos pseudônimos trocada"
grep -q '"max_disk_bytes": 99' "$J" && [ "$(grep signing_key_id "$J")" != "$kid" ] && h_pass "só o id da chave muda no history.json" || h_failed "history.json" "$(cat "$J")"
fresh b
h_run sh "$E" placeholders history; h_expect "placeholders" 0
[ -e "$T/sec/history-keyring" ] && [ ! -s "$T/sec/history-keyring" ] && [ -d "$T/data/history/requests" ] && [ -d "$T/etc/history" ] && h_pass "vazios e pastas para o Compose montar" || h_failed "placeholders" "$(find "$T")"
# pasta de outro dono que já existe não é tocada por dentro
fresh c; mkdir -p "$T/data/history" "$T/fora"; chmod 700 "$T/data/history"; ln -s "$T/fora" "$T/data/history/requests"
h_run sh "$E" placeholders history; h_expect "pasta existente" 0
[ -z "$(ls -A "$T/fora")" ] && h_pass "link plantado não é seguido" || h_failed "link seguido"
# F5: pasta de antes sem requests/: nasce com o dono do contêiner, senão o Compose a criaria como root
fresh e; mkdir -p "$T/data/history"; chmod 700 "$T/data/history"
h_run sh "$E" placeholders history; h_expect "pasta existente sem requests/" 0
[ -d "$T/data/history/requests" ] && [ ! -h "$T/data/history/requests" ] && [ "$(mode "$T/data/history/requests")" = 700 ] && h_pass "requests/ criada 0700" || h_failed "requests/ ausente" "$(ls -la "$T/data/history")"
# F4: desligada, o feed do gate e o giro guardado somem; da trilha, só o começo parado há mais de um dia
off_fixture() {
  mkdir -p "$T/data/gate-log" "$T/data/history/trail"; tr="$T/data/history/trail"
  : >"$T/data/gate-log/history-feed.log"; : >"$T/data/gate-log/history-feed.log.20261220T000000.000000000Z"; : >"$T/data/gate-log/decisions.log"
  for n in 1 2 3 4; do echo s$n >"$tr/history-00000$n.log"; done
  touch -t 202001010000 "$tr/history-000001.log" "$tr/history-000002.log" "$tr/history-000004.log"
}
fresh f; off_fixture
h_run sh "$E" placeholders history; h_expect "ligada: placeholders" 0
[ -e "$T/data/gate-log/history-feed.log" ] && [ -e "$tr/history-000001.log" ] && h_pass "ligada não apaga nada" || h_failed "ligada apagou"
POSSESSIO_HISTORY=off h_run sh "$E" placeholders history; h_expect "desligada: placeholders" 0
[ ! -e "$T/data/gate-log/history-feed.log" ] && [ -z "$(find "$T/data/gate-log" -name "history-feed*")" ] && [ -e "$T/data/gate-log/decisions.log" ] \
  && h_pass "feed do gate e giro guardado apagados, o resto fica" || h_failed "feed ficou" "$(ls "$T/data/gate-log")"
[ ! -e "$tr/history-000001.log" ] && [ ! -e "$tr/history-000002.log" ] && [ -e "$tr/history-000003.log" ] && [ -e "$tr/history-000004.log" ] \
  && h_pass "trilha: só o começo velho sai, nunca o meio" || h_failed "poda da trilha" "$(ls "$tr")"
# BK-DH23: a âncora sai só com a trilha inteira; com segmento no disco ela fica e acusa o corte
echo '{}' >"$T/data/history/anchor.json"; POSSESSIO_HISTORY=off h_run sh "$E" placeholders history
[ -e "$T/data/history/anchor.json" ] && h_pass "âncora fica enquanto há trilha" || h_failed "âncora apagada com trilha no disco"
mkdir -p "$T/data/console"; echo '{}' >"$T/data/console/history-witness.json"
touch -t 202001010000 "$tr"/history-*.log; POSSESSIO_HISTORY=off h_run sh "$E" placeholders history
[ -z "$(ls "$tr")" ] && [ ! -e "$T/data/history/anchor.json" ] && h_pass "trilha toda vencida: a âncora sai junto" || h_failed "âncora órfã" "$(ls -R "$T/data/history")"
[ ! -e "$T/data/console/history-witness.json" ] && h_pass "e a testemunha da console também (BK-DH24)" || h_failed "testemunha órfã"
# ST-1201: trilha que sumiu sem a poda (apagada por quem escreve nela) não leva âncora nem testemunha
echo '{}' >"$T/data/history/anchor.json"; echo '{}' >"$T/data/console/history-witness.json"
POSSESSIO_HISTORY=off h_run sh "$E" placeholders history
[ -e "$T/data/history/anchor.json" ] && [ -e "$T/data/console/history-witness.json" ] && h_pass "trilha apagada por fora: âncora e testemunha ficam" || h_failed "a poda encobriu o corte"
POSSESSIO_HISTORY=on h_run sh "$E" placeholders history
[ -e "$T/data/console/history-witness.json" ] && h_pass "pasta da história existente: testemunha fica" || h_failed "testemunha apagada com a pasta no lugar"
mv "$T/data/history" "$T/data/history.guardada"; h_run sh "$E" placeholders history
[ ! -e "$T/data/console/history-witness.json" ] && [ -d "$T/data/history/requests" ] && h_pass "pasta tirada do caminho: trilha nova, testemunha sai" || h_failed "testemunha da trilha anterior ficou"
fresh g; off_fixture; echo POSSESSIO_HISTORY=off >"$T/etc/host.env"
h_run sh "$E" placeholders history; h_expect "desligada no host.env" 0
[ ! -e "$T/data/gate-log/history-feed.log" ] && [ ! -e "$tr/history-000001.log" ] && h_pass "host.env desligado também limpa" || h_failed "host.env ignorado"
POSSESSIO_SECRETS_DIR=/run/possessio-inexistente h_run sh "$E" ensure history; h_expect "segredos em /run: não gera, diz o que falta" 1
# --- política do navegador (S-0054, BK-CP55, BK-CP73, ST-1156, ST-1161) ---
fresh d; export POSSESSIO_PKI_DIR="$T/pki"
apps() { printf 'POSSESSIO_APPS=2\nPOSSESSIO_APP_1_NAME=loja\nPOSSESSIO_APP_1_HOST=loja.example.com\nPOSSESSIO_APP_2_NAME=intra\nPOSSESSIO_APP_2_HOST=%s\n' "$1" >"$T/etc/apps.env"; }
apps intra.example.com
h_run sh "$E" ensure csp; h_expect "CSP sem CA interna nem certificado: diz o que falta" 1 "entregue $T/pki/csp/csp.crt"
POSSESSIO_CA_DAYS=3650 bash "$H_DIR/mtls/lab-ca.sh" "$T/etc/ca" --ca-only >/dev/null 2>&1; : >"$STUB_LOG"
h_run sh "$E" ensure csp; h_expect "CSP preparada, em observação" 0 "open"
h_called "uma aplicação por -app, com a porta da borda" "/possessio-csp $IMG seed -dir /out -app loja=loja.example.com,loja.example.com:8443 -app intra=intra.example.com,intra.example.com:8443"
[ "$(mode "$T/pki/csp/csp.key")" = 440 ] && [ "$(mode "$T/pki/csp")" = 750 ] && openssl verify -CAfile "$T/etc/ca/ca.crt" "$T/pki/csp/csp.crt" >/dev/null 2>&1 \
  && openssl x509 -in "$T/pki/csp/csp.crt" -noout -text | grep -q 'URI:spiffe://example.org/possessio/csp' && h_pass "certificado da CSP pela CA interna, chave 0440" || h_failed "certificado da CSP" "$(ls -la "$T/pki/csp")"
for x in csp-policy csp-log csp-state; do [ "$(mode "$T/data/$x")" = 700 ] || h_failed "pasta $x 0700"; done
s0=$(cat "$T/pki/csp/csp.crt"); h_run sh "$E" ensure csp; [ "$(cat "$T/pki/csp/csp.crt")" = "$s0" ] && h_pass "certificado não é refeito" || h_failed "certificado refeito"
h_called "modo da borda pela imagem, sem rede" "/possessio-csp $IMG edge -dir /out"
STUB_CSP_EDGE="closed intra=open loja=closed" h_run sh "$E" ensure csp
h_expect "uma aplicação barra: o filtro recusa e cada aplicação tem o seu modo" 0 "closed intra=open loja=closed"
STUB_CSP_EDGE='closed loja=x;reboot' h_run sh "$E" ensure csp; h_expect "modo da borda fora do formato não vai adiante" 1 "ilegível"
apps "x\$(touch $T/injetado)"; : >"$STUB_LOG"; h_run sh "$E" ensure csp; h_not_called "endereço fora do formato não vai para o comando" "intra="
[ ! -e "$T/injetado" ] && h_pass "nem o comando do endereço roda" || h_failed "comando do endereço rodou"
openssl ecparam -name secp384r1 -genkey -noout -out "$T/k" 2>/dev/null; cp "$T/k" "$T/pki/csp/k"; mv -f "$T/pki/csp/k" "$T/pki/csp/csp.key"
h_run sh "$E" ensure csp; h_expect "chave que não casa: não sobe" 1 "não casam"
# guarda de saída: a chave que cifra quem entrou é criada uma vez, fora da pasta de dados (BK-QC19, ST-1277)
apps intra.example.com; h_run sh "$E" ensure egress; h_expect "guarda de saída preparada, sem aplicação" 0
K="$T/etc/egress/state.key"; [ "$(mode "$K")" = 600 ] && grep -Eqx '[0-9a-f]{64}' "$K" && h_pass "chave de 32 bytes, 0600" || h_failed "state.key" "$(ls -la "$T/etc/egress")"
[ "$(mode "$T/data/egress-state")" = 700 ] && [ -z "$(ls -A "$T/data/egress-state")" ] && h_pass "pasta dos logins 0700, sem a chave" || h_failed "egress-state"
s0=$(cat "$K"); chmod 0644 "$K"; h_run sh "$E" ensure egress; [ "$(cat "$K")" = "$s0" ] && h_pass "a chave não é refeita" || h_failed "chave refeita"
[ "$(mode "$K")" = 600 ] && h_pass "chave de antes, legível por outros, volta a 0600" || h_failed "modo da chave de antes" "$(mode "$K")"
printf '%s' "$H_OUT" | grep -q "$s0" && h_failed "chave na saída do comando" || h_pass "a chave não aparece na saída"
# csp.sh: o operador muda a política pela imagem verificada, sem rede
O="$H_ROOT/deploy/container/csp.sh"; : >"$STUB_LOG"
h_run sh "$O" status; h_expect "csp.sh status" 0; h_called "política só leitura no status" "csp-policy:/etc/possessio/csp:ro"
echo '{}' >"$T/p.json"; h_run sh "$O" approve "$T/p.json" "Ana" "motivo"; h_expect "csp.sh approve, borda que não é do apps.sh" 0 "nada a acertar"
h_called "aprovação sem rede, com quem e por quê" "--network none" && h_called "comando do approve" "approve -dir /etc/possessio/csp -file /dev/stdin -by Ana -reason motivo"
# BK-CP73, ST-1161: approve e rollback acertam a borda pelo start.sh quando o modo que a versão pede mudou
cp "$H_DIR/mtls/envoy-production.yaml" "$T/etc/envoy.yaml"; cp "$T/etc/envoy.yaml" "$T/envoy.antes"
printf '#!/bin/sh\necho start >>"%s"\nexit "${FAKE_START_RC:-0}"\n' "$T/start.log" >"$T/start"; chmod +x "$T/start"
export POSSESSIO_ENVOY_CONFIG="$T/etc/envoy.yaml" POSSESSIO_CSP_START="$T/start"
STUB_CSP_EDGE="open api=open" h_run sh "$O" approve "$T/p.json" "Ana" "motivo"; h_expect "approve com a borda em outro modo" 0 "start.sh"
[ "$(cat "$T/start.log" 2>/dev/null)" = start ] && cmp -s "$T/etc/envoy.yaml" "$T/envoy.antes" && h_pass "start.sh chamado; quem troca a borda é ele" || h_failed "approve sem start.sh"
POSSESSIO_HOST_ROOT=1 sh "$H_ROOT/deploy/container/apps.sh" csp-edge open api=open >/dev/null 2>&1; rm -f "$T/etc/envoy-recreate.pending" "$T/start.log"
STUB_CSP_EDGE="open api=open" h_run sh "$O" rollback "Ana" "motivo"; h_expect "rollback com a borda já no modo" 0 "já está"
[ ! -e "$T/start.log" ] && h_pass "borda igual: nada é recriado" || h_failed "start.sh sem mudança"
STUB_CSP_EDGE="closed api=closed" h_run sh "$O" rollback "Ana" "motivo"; h_expect "rollback que muda o modo da borda" 0 "closed api=closed"
[ "$(cat "$T/start.log" 2>/dev/null)" = start ] && h_pass "rollback chama o start.sh" || h_failed "rollback sem start.sh"
touch "$T/etc/envoy-recreate.pending"; rm -f "$T/start.log"; STUB_CSP_EDGE="open api=open" h_run sh "$O" edge; h_expect "csp.sh edge com recriação pendente" 0
[ -e "$T/start.log" ] && h_pass "marca pendente: start.sh mesmo com a borda igual" || h_failed "marca ignorada"
FAKE_START_RC=1 STUB_CSP_EDGE="closed api=closed" h_run sh "$O" edge; h_expect "start.sh que falha é dito" 1 "a política vale, mas a borda não foi trocada"
STUB_CSP_EDGE="closed x;reboot" h_run sh "$O" edge; h_expect "modo ilegível não vai ao apps.sh" 1 "ilegível"
unset POSSESSIO_ENVOY_CONFIG POSSESSIO_CSP_START
h_run sh "$O" approve "$T/p.json"; h_expect "sem quem e por quê mostra o uso" 2 "csp.sh rollback"
rm "$T/data/csp-policy/current"; h_run sh "$O" status; h_expect "sem política em vigor" 1 "sem política"
unset POSSESSIO_PKI_DIR
# Suporte remoto: a pasta do pacote da ponte, criada vazia quando a versão não a trouxe, é lida pela console (65532):
# com o umask 077 do script ela nascia 0700 do root e a tela dizia no_package.
mkdir -p "$H_TMP/rs-tree/deploy" && cp -R "$H_ROOT/deploy/container" "$H_TMP/rs-tree/deploy/"
POSSESSIO_RUN_DIR="$H_TMP/rs-run" POSSESSIO_TELEMETRY_OWNER=$(id -u):$(id -g) h_run sh "$H_TMP/rs-tree/deploy/container/service-setup.sh" placeholders support
h_expect "placeholders do suporte remoto" 0
[ "$(mode "$H_TMP/rs-tree/remote-support")" = 755 ] && [ "$(mode "$H_TMP/rs-run")" = 750 ] && h_pass "pasta do pacote 0755 e do soquete 0750" || h_failed "modos do suporte remoto" "$(mode "$H_TMP/rs-tree/remote-support") $(mode "$H_TMP/rs-run")"
# BK-CO39: sync do plano de controle. ensure sync cria as pastas do contêiner, copia só o bundle.json aplicado e refaz a
# confiança pública pela imagem do gate; copy sync (a unidade possessio-sync-bundle, sem root) só copia, sem seguir link.
if ! dd if=/dev/null of=/dev/null iflag=nofollow,nonblock 2>/dev/null; then
  if command -v gdd >/dev/null 2>&1; then mkdir -p "$H_TMP/ddbin"; ln -s "$(command -v gdd)" "$H_TMP/ddbin/dd"; PATH="$H_TMP/ddbin:$PATH"
  else h_failed "falta dd com iflag=nofollow (GNU coreutils) para testar a cópia do pacote"; fi
fi
GATE=registry.example.com/possessio/gate@sha256:1111111111111111111111111111111111111111111111111111111111111111
fresh sync; mkdir -p "$T/etc/sync"; echo '{"enabled":true}' >"$T/etc/sync/sync.json"
h_run sh "$E" ensure sync; h_expect "sync sem a imagem do gate por digest não fica pronto" 1 "sem POSSESSIO_GATE_IMAGE por digest"
[ "$(mode "$T/data/sync-state")" = 700 ] && [ "$(mode "$T/data/sync-bundle")" = 700 ] && h_pass "pastas do sync 0700 mesmo sem a imagem" || h_failed "pastas do sync"
[ ! -e "$T/etc/sync-trust/trust.json" ] && h_pass "sem imagem, sem confiança" || h_failed "confiança sem imagem"
: >"$STUB_LOG"
POSSESSIO_GATE_IMAGE=$GATE h_run sh "$E" ensure sync; h_expect "ensure sync com a imagem do gate" 0
h_called "sync-trust sem rede, sem capability, sem root, pasta do sync só leitura" "run --rm --pull never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user $(id -u):$(id -g) -v $T/etc/sync:/etc/possessio/sync:ro -v $T/etc/.sync-trust."
[ "$(mode "$T/etc/sync-trust/trust.json")" = 644 ] && [ "$(mode "$T/etc/sync-trust")" = 755 ] && h_pass "trust.json 0644 numa pasta 0755" || h_failed "modos da confiança"
[ -z "$(find "$T/etc/sync-trust" -mindepth 1 ! -name trust.json)" ] && h_pass "pasta da confiança só com trust.json" || h_failed "sobras na pasta da confiança" "$(ls -A "$T/etc/sync-trust")"
POSSESSIO_GATE_IMAGE=registry.example.com/possessio/gate:latest h_run sh "$E" ensure sync; h_expect "imagem do gate por tag é recusada" 1 "por digest"
h_run env -u POSSESSIO_HOST_ROOT sh "$E" copy sync; h_expect "copy sync roda sem root e sem pacote não faz nada" 0
[ -z "$(ls -A "$T/data/sync-bundle")" ] && h_pass "sem pacote aplicado, pasta da console vazia" || h_failed "copiou sem pacote"
printf '{"payload":"v1"}' >"$T/data/sync-state/bundle.json"; echo ancora >"$T/data/sync-state/anchor.json"; echo log >"$T/data/sync-state/changes.log"
h_run env -u POSSESSIO_HOST_ROOT sh "$E" copy sync; h_expect "copy sync copia o pacote aplicado" 0
[ "$(ls -A "$T/data/sync-bundle")" = bundle.json ] && cmp -s "$T/data/sync-state/bundle.json" "$T/data/sync-bundle/bundle.json" \
  && h_pass "só o bundle.json chega à pasta da console, igual" || h_failed "cópia do pacote" "$(ls -A "$T/data/sync-bundle")"
[ "$(mode "$T/data/sync-bundle/bundle.json")" = 644 ] && h_pass "cópia 0644" || h_failed "modo da cópia"
echo segredo >"$H_TMP/segredo"; rm "$T/data/sync-state/bundle.json"; ln -s "$H_TMP/segredo" "$T/data/sync-state/bundle.json"
h_run env -u POSSESSIO_HOST_ROOT sh "$E" copy sync; h_expect "link plantado no estado do gate é recusado" 1 "ilegível"
grep -q segredo "$T/data/sync-bundle/bundle.json" && h_failed "seguiu o link" || h_pass "o link não é seguido e a cópia anterior fica"
[ "$(ls -A "$T/data/sync-bundle")" = bundle.json ] && h_pass "sem temporário para trás" || h_failed "temporário" "$(ls -A "$T/data/sync-bundle")"
rm "$T/data/sync-state/bundle.json"; head -c 1100000 /dev/zero >"$T/data/sync-state/bundle.json"
h_run env -u POSSESSIO_HOST_ROOT sh "$E" copy sync; h_expect "pacote maior que 1 MiB é recusado" 1 "ilegível"
[ "$(cat "$T/data/sync-bundle/bundle.json")" = '{"payload":"v1"}' ] && h_pass "a cópia anterior fica" || h_failed "cópia trocada pelo grande"
rm "$T/data/sync-state/bundle.json"; mkdir "$T/data/sync-state/bundle.json"
h_run env -u POSSESSIO_HOST_ROOT sh "$E" copy sync; h_expect "pasta no lugar do pacote é recusada" 1 "ilegível"
rmdir "$T/data/sync-state/bundle.json"; printf '{"payload":"v2"}' >"$T/data/sync-state/bundle.json"
POSSESSIO_GATE_IMAGE=$GATE h_run sh "$E" ensure sync; h_expect "ensure sync recopia o pacote novo" 0
[ "$(cat "$T/data/sync-bundle/bundle.json")" = '{"payload":"v2"}' ] && h_pass "a subida leva o pacote novo à console" || h_failed "pacote novo"
cp "$T/etc/sync-trust/trust.json" "$H_TMP/trust.antes"
STUB_SYNC_TRUST_FAIL=1 POSSESSIO_GATE_IMAGE=$GATE h_run sh "$E" ensure sync; h_expect "sync-trust que falha sai 1 e diz" 1 "sync-trust falhou"
cmp -s "$T/etc/sync-trust/trust.json" "$H_TMP/trust.antes" && h_pass "a confiança anterior fica" || h_failed "falha trocou a confiança"
STUB_SYNC_TRUST_PRIV=1 POSSESSIO_GATE_IMAGE=$GATE h_run sh "$E" ensure sync; h_expect "confiança com membro d é recusada" 1 "sync-trust falhou"
cmp -s "$T/etc/sync-trust/trust.json" "$H_TMP/trust.antes" && ! grep -q '"d"' "$T/etc/sync-trust/trust.json" && h_pass "JWK com d não chega à pasta da console" || h_failed "JWK com d chegou" "$(cat "$T/etc/sync-trust/trust.json")"
[ -z "$(find "$T/etc" -maxdepth 1 -name '.sync-trust*')" ] && h_pass "sem pasta temporária depois da falha" || h_failed "sobrou temporário" "$(ls -A "$T/etc")"

# BK-PM29, ST-1350: chave do modelo positivo. Nasce uma vez (0400, 32 bytes aleatórios em hex) e uma nova subida não a
# troca; com os segredos em /run, que somem no reinício, vai para a pasta persistente $CONF/secrets; a que o operador
# entregou nos segredos vale; a que existe e é curta não é trocada.
fresh p
h_run sh "$E" ensure positive; h_expect "ensure positive cria a chave" 0 "$T/sec/positive-key"
[ "$(wc -c <"$T/sec/positive-key" | tr -d ' ')" = 64 ] && [ "$(mode "$T/sec/positive-key")" = 400 ] && h_pass "chave 0400 de 64 hex" || h_failed "chave" "$(ls -l "$T/sec")"
[ "$(mode "$T/data/positive")" = 750 ] && h_pass "pasta do modelo 0750 (o WAF lê pelo grupo)" || h_failed "pasta do modelo" "$(ls -ld "$T/data/positive")"
[ -z "$(find "$T/sec" -name '.positive-key*')" ] && h_pass "sem temporário da chave para trás" || h_failed "sobrou temporário"
pk=$(openssl dgst -sha256 -r "$T/sec/positive-key")
h_run sh "$E" ensure positive; h_expect "de novo" 0
[ "$(openssl dgst -sha256 -r "$T/sec/positive-key")" = "$pk" ] && h_pass "reinício não regenera a chave" || h_failed "chave regenerada"
h_run env -u POSSESSIO_HOST_ROOT sh "$E" key positive; h_expect "key positive diz o caminho sem root" 0 "$T/sec/positive-key"
chmod 0600 "$T/sec/positive-key"; printf 'curta' >"$T/sec/positive-key"
h_run sh "$E" ensure positive; h_expect "chave curta é recusada" 1 "não é trocada"
[ "$(cat "$T/sec/positive-key")" = curta ] && h_pass "chave que existe não é trocada" || h_failed "chave curta trocada"
fresh q
POSSESSIO_SECRETS_DIR=/run/possessio-test-volatil h_run sh "$E" ensure positive
h_expect "segredos em /run: a chave vai para a pasta persistente" 0 "$T/etc/secrets/positive-key"
[ -s "$T/etc/secrets/positive-key" ] && [ "$(mode "$T/etc/secrets")" = 700 ] && [ ! -e /run/possessio-test-volatil ] \
  && h_pass "chave em \$CONF/secrets (0700), nada em /run" || h_failed "chave com segredos voláteis" "$(ls -la "$T/etc" 2>&1)"
pk=$(openssl dgst -sha256 -r "$T/etc/secrets/positive-key")
POSSESSIO_SECRETS_DIR=/run/possessio-test-volatil h_run sh "$E" ensure positive; h_expect "de novo com /run" 0 "$T/etc/secrets/positive-key"
[ "$(openssl dgst -sha256 -r "$T/etc/secrets/positive-key")" = "$pk" ] && h_pass "a persistente sobrevive ao reinício" || h_failed "persistente regenerada"
fresh r; printf '%064d' 5 >"$T/sec/positive-key"
POSSESSIO_SECRETS_DIR="$T/sec" h_run sh "$E" ensure positive; h_expect "chave do operador nos segredos vale" 0 "$T/sec/positive-key"
[ "$(cat "$T/sec/positive-key")" = "$(printf '%064d' 5)" ] && h_pass "chave do operador intocada" || h_failed "chave do operador trocada"
unset POSSESSIO_CONFIG_DIR POSSESSIO_SECRETS_DIR POSSESSIO_DATA_DIR
h_done
