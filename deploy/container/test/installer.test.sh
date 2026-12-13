#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# S-0040 BK-CD60..CD68: interface do instalador (com e sem TTY), respostas por arquivo e o comando de entrada, que
# nunca executa nada sem verificar a assinatura. Sem rede, sem root de verdade (id e cosign são stubs).
. "$(dirname "$0")/../../hardening/test/lib.sh"
C="$H_ROOT/deploy/container"
T=$(mktemp -d "${TMPDIR:-/tmp}/possessio-installer.XXXXXX")

echo "== interface (lib/ui.sh)"
out=$(UI_PLAIN=1 sh -c ". '$C/lib/ui.sh'; UI_LOG='$T/ui.log'; ui_init; ui_step 2 9 'Atualizar'; ui_ok 'feito'; ui_warn 'cuidado';
  for p in 0 5 12 30 55 99 100; do ui_bar \$p 100 pacotes; done; ui_bar_done; ui_summary_row WAF warn monitor" 2>&1)
printf '%s' "$out" | grep -q "$(printf '\033')" && h_failed "sem TTY: nenhum código de controle" "$out" || h_pass "sem TTY: nenhum código de controle"
printf '%s' "$out" | grep -q '\[2/9\] Atualizar' && h_pass "sem TTY: etapa numerada em linha simples" || h_failed "etapa numerada" "$out"
[ "$(printf '%s\n' "$out" | grep -c '%')" -le 11 ] && h_pass "sem TTY: barra vira poucas linhas (a cada 10%)" || h_failed "barra sem TTY" "$out"
grep -q 'etapa 2/9: Atualizar' "$T/ui.log" && grep -q 'camada WAF: warn monitor' "$T/ui.log" && h_pass "tudo também no registro" || h_failed "registro" "$(cat "$T/ui.log")"
out=$(sh -c ". '$C/lib/ui.sh'; UI_LOG=/dev/null; ui_init; UI_INTERACTIVE=0; X=''; ui_ask X 'pergunta' padrao '[a-z]+'; echo \"X=\$X\"
  Y=arquivo; ui_ask Y 'pergunta' padrao; echo \"Y=\$Y\"; Z=''; ui_choose Z 'escolha' b 'a:um' 'b:dois'; echo \"Z=\$Z\"" </dev/null 2>&1)
printf '%s' "$out" | grep -q 'X=padrao' && printf '%s' "$out" | grep -q 'Y=arquivo' && printf '%s' "$out" | grep -q 'Z=b' \
  && h_pass "sem terminal: padrão; resposta do arquivo prevalece" || h_failed "respostas sem terminal" "$out"

echo "== comando de entrada (bootstrap.sh)"
B="$T/bin"; mkdir -p "$B"
printf '#!/bin/sh\necho 0\n' >"$B/id"
printf '#!/bin/sh\ncase "$1" in version) echo "GitVersion:    v2.6.5" ;; verify-blob) [ -n "${STUB_BAD_SIG:-}" ] && { echo "invalid signature" >&2; exit 1; }; exit 0 ;; esac\n' >"$B/cosign"
printf '#!/bin/sh\necho "$*" >>"%s/wizard.called"\n' "$T" >"$T/fake-wizard.sh"
chmod +x "$B/id" "$B/cosign"
mkdir -p "$T/pkg/possessio-stack-9.9.9/deploy/container"
cp "$T/fake-wizard.sh" "$T/pkg/possessio-stack-9.9.9/deploy/container/wizard.sh"
(cd "$T/pkg/possessio-stack-9.9.9" && sha256sum deploy/container/wizard.sh >SHA256SUMS 2>/dev/null || shasum -a 256 deploy/container/wizard.sh >SHA256SUMS)
tar -czf "$T/possessio-stack-9.9.9.tar.gz" -C "$T/pkg" possessio-stack-9.9.9
: >"$T/lab.pub"
run_boot() { H_OUT=$(env PATH="$B:$PATH" POSSESSIO_INSTALL_DIR="$T/dest" "$@" 2>&1); H_RC=$?; }

if [ "$(uname -s)" = Linux ] && command -v sha256sum >/dev/null; then
  run_boot sh "$C/bootstrap.sh" --bundle "$T/possessio-stack-9.9.9.tar.gz" --key "$T/lab.pub"
  h_expect "sem arquivo de assinatura nada é instalado" 1 "sem assinatura nada é instalado"
  : >"$T/possessio-stack-9.9.9.tar.gz.sigstore.json"
  STUB_BAD_SIG=1 run_boot sh "$C/bootstrap.sh" --bundle "$T/possessio-stack-9.9.9.tar.gz" --key "$T/lab.pub"
  h_expect "assinatura inválida: nada é extraído nem executado" 1 "ASSINATURA DO PACOTE INVÁLIDA"
  [ ! -e "$T/dest/possessio-stack-9.9.9" ] && [ ! -e "$T/wizard.called" ] && h_pass "nada extraído, assistente não chamado" || h_failed "extraiu com assinatura inválida"
  run_boot sh "$C/bootstrap.sh" --bundle "$T/possessio-stack-9.9.9.tar.gz"
  h_expect "sem identidade do CI nem chave: recusa" 1 "--identity e --issuer"
  run_boot sh "$C/bootstrap.sh" --bundle "$T/possessio-stack-9.9.9.tar.gz" --key "$T/lab.pub" -- --answers r.env
  h_expect "assinatura válida: extrai, confere SHA256SUMS e chama o assistente" 0 "iniciando o assistente"
  grep -q -- '--answers r.env' "$T/wizard.called" && h_pass "argumentos depois de -- vão para o assistente" || h_failed "argumentos do assistente"
  echo "adulterado" >>"$T/pkg/possessio-stack-9.9.9/deploy/container/wizard.sh"
  tar -czf "$T/possessio-stack-9.9.9.tar.gz" -C "$T/pkg" possessio-stack-9.9.9
  run_boot sh "$C/bootstrap.sh" --bundle "$T/possessio-stack-9.9.9.tar.gz" --key "$T/lab.pub"
  h_expect "arquivo alterado dentro do pacote: SHA256SUMS recusa" 1 "SHA256SUMS interno não confere"
  run_boot sh "$C/bootstrap.sh" --version 1.0 --release-url http://insecure.example.com --key "$T/lab.pub"
  h_expect "download só por HTTPS" 1 "só baixo por HTTPS"
else
  run_boot sh "$C/bootstrap.sh" --bundle "$T/x.tar.gz" --key "$T/lab.pub"
  h_expect "fora do Linux recusa antes de tudo" 1 "só Linux"
fi
run_boot env PATH="$PATH" sh "$C/bootstrap.sh" --nada
h_expect "argumento desconhecido é erro de uso" 2 "argumento desconhecido"

echo "== assistente (wizard.sh)"
H_OUT=$(sh "$C/wizard.sh" --help 2>&1); H_RC=$?; h_expect "ajuda lista as nove etapas" 0 "verifica e sobe"
H_OUT=$(env PATH="$B:$PATH" sh "$C/wizard.sh" --bogus 2>&1); H_RC=$?; h_expect "argumento desconhecido é erro de uso" 2 "argumento desconhecido"
grep -q "ANS_KEYS=" "$C/wizard.sh" && ! grep -Eq '^\s*\. "\$answers"|source "\$answers"' "$C/wizard.sh" \
  && h_pass "respostas lidas por lista de chaves, nunca executadas" || h_failed "respostas executadas"
# A borda gerada passa no check-edge-tls: os marcadores existem no modelo de produção.
grep -q '# possessio:routes-begin' "$H_ROOT/deploy/hardening/mtls/envoy-production.yaml" && grep -q '# possessio:backends-end' "$H_ROOT/deploy/hardening/mtls/envoy-production.yaml" \
  && h_pass "modelo da borda com marcadores de rotas e destinos" || h_failed "marcadores"

echo "== KMS virtual: aceite do risco (S-0045, BK-KM06, ST-474)"
rk() { H_OUT=$(env -i PATH="$PATH" "$@" sh -c ". '$C/lib/ui.sh'; UI_LOG='$T/risk.log'; ui_init; UI_INTERACTIVE=0; RISK_TEXT_FILE='$C/software-kms-risk.txt'
  . '$C/lib/software-risk.sh'; risk_ask vault-local gate-assertion '$T/risk/software-risk.json'" </dev/null 2>&1); H_RC=$?; }
rk; h_expect "sem terminal e sem aceite no arquivo de respostas: recusa" 1 "POSSESSIO_ACCEPT_SOFTWARE_KEY=DE_ACORDO"
[ ! -e "$T/risk/software-risk.json" ] && h_pass "nada gravado sem aceite" || h_failed "gravou sem aceite"
rk POSSESSIO_ACCEPT_SOFTWARE_KEY=sim POSSESSIO_RISK_BY=ana; h_expect "aceite precisa ser DE_ACORDO literal" 1 "DE_ACORDO"
rk POSSESSIO_ACCEPT_SOFTWARE_KEY=DE_ACORDO POSSESSIO_RISK_BY='ana;rm'; h_expect "quem aceita com caractere de shell: recusa" 1 "nome simples"
rk POSSESSIO_ACCEPT_SOFTWARE_KEY=DE_ACORDO POSSESSIO_RISK_BY=ana; h_expect "com aceite: grava" 0 "aceito por ana"
grep -q "NÃO recomendado" <<<"$H_OUT" && h_pass "o texto inteiro do risco é mostrado" || h_failed "risco não mostrado" "$H_OUT"
f="$T/risk/software-risk.json"
sha=$({ sha256sum "$C/software-kms-risk.txt" 2>/dev/null || shasum -a 256 "$C/software-kms-risk.txt"; } | cut -d' ' -f1)
grep -q "\"risk_sha256\": \"$sha\"" "$f" && grep -q '"accepted_by": "ana"' "$f" && grep -q '"via": "installer"' "$f" && grep -q '"accepted_at": "20' "$f" \
  && h_pass "aceite com texto, quem, quando e onde" || h_failed "conteúdo do aceite" "$(cat "$f")"
grep -q "aceite de risco do KMS virtual: por ana" "$T/risk.log" && h_pass "aceite no registro da instalação" || h_failed "registro do aceite"
rk; h_expect "retomada: aceite do mesmo texto já gravado vale" 0 "já registrado"
grep -q "grep -v '^POSSESSIO_ACCEPT_SOFTWARE_KEY='" "$C/wizard.sh" && h_pass "aceite fora do arquivo de respostas reaproveitável" || h_failed "aceite salvo nas respostas"
echo "== aplicações protegidas (apps.sh)"
cat >"$T/apps.env" <<'APPS'
POSSESSIO_APPS=2
POSSESSIO_APP_1_NAME=dvwa
POSSESSIO_APP_1_HOST=dvwa.example.com
POSSESSIO_APP_1_UPSTREAM=http://10.0.0.10
POSSESSIO_APP_1_PREFIX=/
POSSESSIO_APP_1_MODE=monitor
POSSESSIO_APP_1_OWNER=sec@example.com
POSSESSIO_APP_1_SET_AT=2026-12-01T00:00:00Z
POSSESSIO_APP_1_EXPIRES=2026-12-15T00:00:00Z
POSSESSIO_APP_1_RELAY=off
POSSESSIO_APP_2_NAME=api
POSSESSIO_APP_2_HOST=api.example.com
POSSESSIO_APP_2_UPSTREAM=https://10.0.0.11:8443
POSSESSIO_APP_2_PREFIX=/api
POSSESSIO_APP_2_MODE=enforce
POSSESSIO_APP_2_PLATFORM=iis-aspnet
POSSESSIO_APP_2_RELAY=off
APPS
H_OUT=$(sh "$C/apps.sh" check "$T/apps.env" 2>&1); H_RC=$?; h_expect "arquivo válido: lista as aplicações" 0 "2 aplicação(ões) válidas"
H_OUT=$(sh "$C/apps.sh" render "$T/apps.env" "$T/gate.json" "$T/envoy.yaml" 2>&1); H_RC=$?; h_expect "gera gate e borda" 0 ""
grep -q '"id":"api","match":"/api/\*\*","origin":"https://api.example.com","backend":"api","require":"dpop"}' "$T/gate.json" \
  && grep -q '"id":"dvwa","match":"/\*\*".*"mode":"monitor","owner":"sec@example.com"' "$T/gate.json" \
  && h_pass "uma rota por aplicação, modo e dono do arquivo" || h_failed "rotas do gate" "$(cat "$T/gate.json")"
grep -q 'address: 10.0.0.11, port_value: 8443' "$T/envoy.yaml" && grep -q 'address: 10.0.0.10, port_value: 80 ' "$T/envoy.yaml" && grep -q 'sni: 10.0.0.11' "$T/envoy.yaml" \
  && h_pass "destino interno com porta (80 por padrão) e TLS até o https" || h_failed "destinos da borda" "$(grep -A9 'name: app_' "$T/envoy.yaml")"
awk '/- name: api$/,/route: \{ cluster: app_api[ ,]/' "$T/envoy.yaml" | grep -q 'grpc_initial_metadata: \[ { key: x-possessio-platform, value: iis-aspnet } \]' \
  && ! awk '/- name: dvwa$/,/route: \{ cluster: app_dvwa[ ,]/' "$T/envoy.yaml" | grep -q 'x-possessio-platform' \
  && h_pass "plataforma iis-aspnet marca só o host virtual dela no ext_proc (BK-WAF47)" || h_failed "marca de plataforma" "$(grep -B2 -A12 'name: api$' "$T/envoy.yaml")"
sed 's/PLATFORM=iis-aspnet/PLATFORM=php/' "$T/apps.env" >"$T/php.env"
H_OUT=$(sh "$C/apps.sh" render "$T/php.env" "$T/gate-php.json" "$T/envoy-php.yaml" 2>&1); H_RC=$?; h_expect "plataforma php aceita (BK-WAF51)" 0 ""
grep -q 'grpc_initial_metadata: \[ { key: x-possessio-platform, value: php } \]' "$T/envoy-php.yaml" \
  && h_pass "plataforma php marca o host virtual dela no ext_proc (BK-WAF51)" || h_failed "marca de plataforma php"
"$H_ROOT/deploy/hardening/check-edge-tls.sh" - <"$T/envoy.yaml" >/dev/null 2>&1 && h_pass "borda gerada passa no check-edge-tls" || h_failed "check-edge-tls da borda gerada"
# ST-745: cada aplicação recebe as recusas baratas da referência (405 e 413) e nenhum vhost aceita qualquer Host.
[ "$(grep -c '# possessio-l7:begin early-routes' "$T/envoy.yaml")" = 2 ] && grep -q 'range_match: { start: 65537' "$T/envoy.yaml" \
  && h_pass "405 e 413 da borda na frente das rotas de cada aplicação" || h_failed "early-routes por aplicação" "$(grep -n 'possessio-l7\|name: ' "$T/envoy.yaml")"
# BK-L7-65: o 400 de byte de controle no :path também vai na frente das rotas de cada aplicação.
[ "$(grep -c 'name: ":path", string_match: { safe_regex:' "$T/envoy.yaml")" = 2 ] \
  && h_pass "400 de byte de controle na frente das rotas de cada aplicação" || h_failed "byte de controle por aplicação" "$(grep -n ':path' "$T/envoy.yaml")"
grep -q 'domains: \["\*"\]' "$T/envoy.yaml" && h_failed "vhost com domains *" || h_pass "nenhum vhost com domains *"
grep -q 'normalize_path: true' "$T/envoy.yaml" && grep -q 'with_request_body:' "$T/envoy.yaml" \
  && h_pass "borda gerada normaliza o caminho e manda o corpo ao gate" || h_failed "normalize_path ou with_request_body"
for c in 's/MODE=enforce/MODE=block/' 's/:8443/:70000/' 's/PREFIX=\/api/PREFIX=\//' 's/APP_2_NAME=api/APP_2_NAME=dvwa/' '/APP_1_OWNER/d' \
         's/2026-12-15/2027-01-15/' 's/PLATFORM=iis-aspnet/PLATFORM=iis/' 's/PLATFORM=iis-aspnet/PLATFORM=iis-aspnet,x/' 's/dvwa.example.com/dvwa.example.com;id/' 's/^POSSESSIO_APPS=2/POSSESSIO_APPS=2\nPOSSESSIO_TLS_KEY=x/'; do
  sed "$c" "$T/apps.env" >"$T/bad.env"
  H_OUT=$(sh "$C/apps.sh" check "$T/bad.env" 2>&1); H_RC=$?; h_expect "recusa arquivo inválido ($c)" 2 "apps:"
done
if [ "$(id -u)" != 0 ]; then H_OUT=$(sh "$C/apps.sh" apply "$T/apps.env" --yes 2>&1); H_RC=$?; h_expect "apply exige root" 1 "rode como root"; fi
grep -q 'apps.sh" render /etc/possessio/apps.env' "$C/wizard.sh" && h_pass "o assistente gera pelo mesmo apps.sh" || h_failed "assistente sem apps.sh"

echo "== desafio anti-robô no apps.env (BK-CO32)"
grep -q '"challenge": { "when": "under-attack", "provider": "native", "postureRuntimeRoot": "/etc/envoy/runtime" }' "$T/gate.json" \
  && h_pass "sem chave de desafio: nativo só sob ataque, postura da camada de runtime" || h_failed "bloco challenge padrão" "$(grep challenge "$T/gate.json")"
{ cat "$T/apps.env"; printf 'POSSESSIO_CHALLENGE_PROVIDER=turnstile\nPOSSESSIO_CHALLENGE_WHEN=always\nPOSSESSIO_CHALLENGE_SITE_KEY=0x4AAAAAAABkMYinukE8nzY\nPOSSESSIO_CHALLENGE_HOSTNAME=dvwa.example.com\n'; } >"$T/ts.env"
H_OUT=$(sh "$C/apps.sh" render "$T/ts.env" "$T/gate-ts.json" "$T/envoy-ts.yaml" 2>&1); H_RC=$?; h_expect "Turnstile: gera o gate" 0 ""
grep -q '"provider": "turnstile", "postureRuntimeRoot": "/etc/envoy/runtime","turnstile":{"siteKey":"0x4AAAAAAABkMYinukE8nzY","hostname":"dvwa.example.com"}' "$T/gate-ts.json" \
  && h_pass "Turnstile: chave pública e nome no gate, sem segredo" || h_failed "bloco turnstile" "$(grep challenge "$T/gate-ts.json")"
{ cat "$T/apps.env"; printf 'POSSESSIO_CHALLENGE_PROVIDER=recaptcha-v3\nPOSSESSIO_CHALLENGE_SITE_KEY=6LcAAAAAAAAAAAAAAAAAAAAAAA\nPOSSESSIO_CHALLENGE_ACTION=login\n'; } >"$T/rc.env"
H_OUT=$(sh "$C/apps.sh" render "$T/rc.env" "$T/gate-rc.json" "$T/envoy-rc.yaml" 2>&1); H_RC=$?; h_expect "reCAPTCHA: gera o gate" 0 ""
grep -q '"recaptchaV3":{"siteKey":"6LcAAAAAAAAAAAAAAAAAAAAAAA","action":"login"}' "$T/gate-rc.json" && h_pass "reCAPTCHA: chave e ação no gate" || h_failed "bloco recaptcha" "$(grep challenge "$T/gate-rc.json")"
for c in 's/^POSSESSIO_CHALLENGE_ACTION=login$//' 's/^POSSESSIO_CHALLENGE_PROVIDER=recaptcha-v3$/POSSESSIO_CHALLENGE_PROVIDER=hcaptcha/' \
         's/^POSSESSIO_CHALLENGE_SITE_KEY=.*$/POSSESSIO_CHALLENGE_SITE_KEY=curta/' 's/^POSSESSIO_CHALLENGE_PROVIDER=recaptcha-v3$/POSSESSIO_CHALLENGE_PROVIDER=native/' \
         's/^POSSESSIO_CHALLENGE_ACTION=login$/POSSESSIO_CHALLENGE_SECRET=0x4AAAAAAAsegredo/'; do
  sed "$c" "$T/rc.env" >"$T/bad.env"
  H_OUT=$(sh "$C/apps.sh" check "$T/bad.env" 2>&1); H_RC=$?; h_expect "recusa desafio inválido ($c)" 2 "apps:"
done
if [ "$(id -u)" != 0 ]; then H_OUT=$(sh "$C/apps.sh" challenge-secret 2>&1 </dev/null); H_RC=$?; h_expect "challenge-secret exige root" 1 "rode como root"; fi

echo "== idiomas da base falsa (apps.sh deceive-langs, BK-Z89)"
mkdir -p "$T/conf"; printf 'POSSESSIO_RUNTIME=docker\nPOSSESSIO_DECEIVE_LANGS=auto\n' >"$T/conf/host.env"; chmod 0640 "$T/conf/host.env"
# id falso só aqui: a configuração é uma pasta temporária e deceive-langs não sobe nem recria nada
H_OUT=$(env PATH="$B:$PATH" POSSESSIO_CONFIG_DIR="$T/conf" sh "$C/apps.sh" deceive-langs pt,es 2>&1); H_RC=$?; h_expect "grava a lista" 0 "POSSESSIO_DECEIVE_LANGS=pt,es"
[ "$(grep -c '^POSSESSIO_DECEIVE_LANGS=' "$T/conf/host.env")" = 1 ] && grep -qx 'POSSESSIO_DECEIVE_LANGS=pt,es' "$T/conf/host.env" && grep -qx 'POSSESSIO_RUNTIME=docker' "$T/conf/host.env" \
  && h_pass "troca a linha, mantém as outras" || h_failed "host.env" "$(cat "$T/conf/host.env")"
m=$(stat -c %a "$T/conf/host.env" 2>/dev/null || stat -f %Lp "$T/conf/host.env"); [ "$m" = 640 ] && h_pass "mantém o modo do host.env" || h_failed "modo $m"
for v in 'pt,xx' 'PT' 'pt;id' '' 'auto,pt'; do
  H_OUT=$(env PATH="$B:$PATH" POSSESSIO_CONFIG_DIR="$T/conf" sh "$C/apps.sh" deceive-langs "$v" 2>&1); H_RC=$?; h_expect "recusa idiomas inválidos ($v)" 2 "idiomas"
done
grep -qx 'POSSESSIO_DECEIVE_LANGS=pt,es' "$T/conf/host.env" && h_pass "recusa não mexe no arquivo" || h_failed "arquivo mudou numa recusa"
grep -q 'challenge-secret' "$C/wizard.sh" && grep -q 'POSSESSIO_CHALLENGE_SECRET_FILE: /run/secrets/challenge-secret' "$H_ROOT/deploy/hardening/compose/compose.production.yaml" \
  && h_pass "segredo do desafio: vazio criado pelo assistente, entregue ao gate como segredo do Compose" || h_failed "segredo do desafio no assistente/Compose"

echo "== segundo salto (apps.sh, possessio-relay, relay.md, BK-RY30, BK-RY31, BK-RY32, BK-RY33, ST-771, ST-773, ST-774)"
grep -v '_RELAY=' "$T/apps.env" >"$T/relay.env"
H_OUT=$(sh "$C/apps.sh" render "$T/relay.env" "$T/gate-r.json" "$T/envoy-r.yaml" "" "$T/compose.relay.yaml" 2>&1); H_RC=$?
h_expect "sem a chave RELAY: relay em observação nas duas aplicações" 0 ""
grep -q 'address: relay-dvwa, port_value: 8080' "$T/envoy-r.yaml" && grep -q 'address: relay-api, port_value: 8080' "$T/envoy-r.yaml" \
  && ! grep -q 'address: 10.0.0.1[01]' "$T/envoy-r.yaml" && ! grep -q 'sni: 10.0.0.11' "$T/envoy-r.yaml" \
  && h_pass "a borda fala só com os relays, nunca com o destino" || h_failed "destinos da borda com relay" "$(grep -A9 'name: app_' "$T/envoy-r.yaml")"
grep -q 'host_rewrite_literal: "api.example.com"' "$T/envoy-r.yaml" && h_pass "Host da aplicação continua fixo pela borda (BK-WAF50)" || h_failed "Host com relay"
"$H_ROOT/deploy/hardening/check-edge-tls.sh" - <"$T/envoy-r.yaml" >/dev/null 2>&1 && h_pass "borda com relay passa no check-edge-tls" || h_failed "check-edge-tls com relay"
grep -q '"-mode", "observe", "-upstream", "https://10.0.0.11:8443", "-origin", "https://api.example.com", "-audience", "api"' "$T/compose.relay.yaml" \
  && grep -q '"-upstream", "http://10.0.0.10", "-origin", "https://dvwa.example.com", "-audience", "dvwa"' "$T/compose.relay.yaml" \
  && h_pass "um relay por aplicação, com destino, origem e audiência da rota" || h_failed "serviços relay" "$(cat "$T/compose.relay.yaml")"
grep -q 'seccomp=${POSSESSIO_SECCOMP_DIR:-/etc/possessio/seccomp}/possessio-relay.json' "$T/compose.relay.yaml" \
  && grep -q 'POSSESSIO_SECOPT_RELAY:-apparmor=possessio-relay' "$T/compose.relay.yaml" && grep -q 'cap_drop: \[ALL\]' "$T/compose.relay.yaml" \
  && grep -q 'read_only: true' "$T/compose.relay.yaml" && h_pass "relay com seccomp e AppArmor próprios, sem capability, só leitura (BK-RY40)" || h_failed "endurecimento do relay"
grep -q 'networks: \[relay, legacy\]' "$T/compose.relay.yaml" && grep -q 'relay: { internal: true }' "$T/compose.relay.yaml" \
  && ! grep -q 'edge\|core\|kms' "$T/compose.relay.yaml" | grep -v '^#' >/dev/null \
  && h_pass "relay só nas redes relay (interna) e legacy" || h_failed "redes do relay"
if grep -q 'gate.key\|assertion' "$T/compose.relay.yaml"; then h_failed "relay com acesso à chave do gate"; else h_pass "relay sem chave do gate: só o JWKS público (BK-RY33)"; fi
sed 's/^POSSESSIO_APP_2_RELAY=off/POSSESSIO_APP_2_RELAY=block/; s/^POSSESSIO_APP_1_RELAY=off/POSSESSIO_APP_1_RELAY=observe/' "$T/apps.env" >"$T/relay-block.env"
H_OUT=$(sh "$C/apps.sh" render "$T/relay-block.env" "$T/gate-b.json" "$T/envoy-b.yaml" "" "$T/compose-b.yaml" 2>&1); H_RC=$?
h_expect "block numa aplicação em enforce gera" 0 ""
grep -q '"-mode", "block", "-upstream", "https://10.0.0.11:8443"' "$T/compose-b.yaml" && h_pass "relay em block na aplicação em enforce" || h_failed "modo block"
H_OUT=$(sh "$C/apps.sh" render "$T/apps.env" "$T/gate-o.json" "$T/envoy-o.yaml" "" "$T/compose-b.yaml" 2>&1); H_RC=$?
[ ! -f "$T/compose-b.yaml" ] && grep -q 'address: 10.0.0.10' "$T/envoy-o.yaml" && h_pass "relay off nas duas: sem compose de relay, borda direta" || h_failed "relay off"
for c in 's/^POSSESSIO_APP_1_RELAY=off/POSSESSIO_APP_1_RELAY=block/' 's/^POSSESSIO_APP_2_RELAY=off/POSSESSIO_APP_2_RELAY=enforce/' 's/^POSSESSIO_APP_2_RELAY=off/POSSESSIO_APP_2_RELAY=on/'; do
  sed "$c" "$T/apps.env" >"$T/bad.env"
  H_OUT=$(sh "$C/apps.sh" check "$T/bad.env" 2>&1); H_RC=$?; h_expect "recusa relay inválido ($c)" 2 "relay"
done
printf '#!/bin/sh\necho 0123456789abcdef0123\n' >"$T/docker-stub"; printf '#!/bin/sh\necho "$*" >>"%s/ipt.log"; exit 1\n' "$T" >"$T/ipt-stub"
chmod +x "$T/docker-stub" "$T/ipt-stub"
H_OUT=$(POSSESSIO_DOCKER="$T/docker-stub" POSSESSIO_IPTABLES="$T/ipt-stub" sh "$C/apps.sh" relay-lock status "$T/relay.env" 2>&1); H_RC=$?
h_expect "relay-lock status lê a regra da rede public" 0 "desligado (br-0123456789ab)"
grep -q -- '-C DOCKER-USER -i br-0123456789ab ! -o br-0123456789ab -m conntrack --ctstate NEW -m comment --comment possessio-relay-lock -j DROP' "$T/ipt.log" \
  && h_pass "regra: conexão nova que sai da rede da borda cai (BK-RY32)" || h_failed "regra do relay-lock" "$(cat "$T/ipt.log")"
if [ "$(id -u)" != 0 ]; then H_OUT=$(sh "$C/apps.sh" relay-lock on "$T/relay.env" 2>&1); H_RC=$?; h_expect "relay-lock on exige root" 1 "rode como root"; fi
grep -q 'POSSESSIO_APP_%s_RELAY=observe' "$C/wizard.sh" && grep -q 'compose.relay.yaml' "$C/wizard.sh" && grep -q 'start.sh" --gate-jwks' "$C/wizard.sh" \
  && h_pass "o assistente instala com relay em observação" || h_failed "assistente sem relay"

echo "== IP real do cliente na borda (apps.sh, BK-BAN14, S-0052)"
grep -q 'filter_chain_match: {}  # possessio:clientip-match' "$T/envoy.yaml" && grep -q 'xff_num_trusted_hops: 0  # possessio:clientip-hops' "$T/envoy.yaml" \
  && h_pass "sem proxy: a borda aceita qualquer origem e usa o par da conexão" || h_failed "clientes diretos" "$(grep clientip "$T/envoy.yaml")"
cp "$T/apps.env" "$T/cf.env"; echo 'POSSESSIO_EDGE_CLIENT_IP=cloudflare' >>"$T/cf.env"
H_OUT=$(sh "$C/apps.sh" render "$T/cf.env" "$T/gate.json" "$T/envoy-cf.yaml" 2>&1); H_RC=$?; h_expect "cloudflare: gera a borda" 0 ""
grep -q 'address_prefix: "173.245.48.0", prefix_len: 20' "$T/envoy-cf.yaml" && grep -q 'xff_num_trusted_hops: 1 ' "$T/envoy-cf.yaml" && ! grep -q 'address_prefix: "2400:cb00::"' "$T/envoy-cf.yaml" \
  && h_pass "cloudflare: só as faixas IPv4 da Cloudflare abrem conexão; um salto do X-Forwarded-For" || h_failed "borda com cloudflare" "$(grep clientip "$T/envoy-cf.yaml" | cut -c1-200)"
"$H_ROOT/deploy/hardening/check-edge-tls.sh" - <"$T/envoy-cf.yaml" >/dev/null 2>&1 && h_pass "borda com cloudflare passa no check-edge-tls" || h_failed "check-edge-tls com cloudflare"
cp "$T/apps.env" "$T/px.env"; printf 'POSSESSIO_EDGE_CLIENT_IP=proxies\nPOSSESSIO_EDGE_PROXY_CIDRS=10.20.0.0/16,192.0.2.0/24\nPOSSESSIO_EDGE_PROXY_HOPS=2\n' >>"$T/px.env"
H_OUT=$(sh "$C/apps.sh" render "$T/px.env" "$T/gate.json" "$T/envoy-px.yaml" 2>&1); H_RC=$?; h_expect "proxies: gera a borda" 0 ""
grep -q '{ address_prefix: "10.20.0.0", prefix_len: 16 }, { address_prefix: "192.0.2.0", prefix_len: 24 }' "$T/envoy-px.yaml" && grep -q 'xff_num_trusted_hops: 2 ' "$T/envoy-px.yaml" \
  && h_pass "proxies: faixas e saltos do arquivo" || h_failed "borda com proxies" "$(grep clientip "$T/envoy-px.yaml")"
for x in 'POSSESSIO_EDGE_CLIENT_IP=proxies' 'POSSESSIO_EDGE_CLIENT_IP=proxies\nPOSSESSIO_EDGE_PROXY_CIDRS=0.0.0.0/0' \
         'POSSESSIO_EDGE_CLIENT_IP=proxies\nPOSSESSIO_EDGE_PROXY_CIDRS=2001:db8::/32' 'POSSESSIO_EDGE_CLIENT_IP=proxies\nPOSSESSIO_EDGE_PROXY_CIDRS=10.0.0.0/8\nPOSSESSIO_EDGE_PROXY_HOPS=4' \
         'POSSESSIO_EDGE_CLIENT_IP=cloudflare\nPOSSESSIO_EDGE_PROXY_HOPS=2' 'POSSESSIO_EDGE_CLIENT_IP=everyone' 'POSSESSIO_EDGE_PROXY_CIDRS=10.0.0.0/8' \
         'POSSESSIO_EDGE_CLIENT_IP=proxies\nPOSSESSIO_EDGE_PROXY_CIDRS=10.0.0.300/8'; do
  { cat "$T/apps.env"; printf "$x\n"; } >"$T/bad.env"
  H_OUT=$(sh "$C/apps.sh" check "$T/bad.env" 2>&1); H_RC=$?; h_expect "recusa IP real inválido ($x)" 2 "apps:"
done
# Prova de origem da Cloudflare (BK-BAN19): log troca a CA e registra quem chega sem certificado; require exige.
for m in log require; do
  cp "$T/cf.env" "$T/op-$m.env"; echo "POSSESSIO_EDGE_ORIGIN_PROOF=$m" >>"$T/op-$m.env"
  H_OUT=$(sh "$C/apps.sh" render "$T/op-$m.env" "$T/g-$m.json" "$T/e-$m.yaml" 2>&1); H_RC=$?; h_expect "prova de origem $m gera a borda" 0 ""
done
grep -q 'trusted_ca: { filename: /etc/possessio/tls/cloudflare-origin-ca.crt }' "$T/e-log.yaml" && grep -q 'expression: "!connection.mtls"' "$T/e-log.yaml" \
  && grep -q 'require_client_certificate: false' "$T/e-log.yaml" && grep -q 'include_peer_certificate: false' "$T/e-log.yaml" \
  && h_pass "log: CA da prova, registra quem chega sem ela, não exige, certificado não vai ao gate" || h_failed "borda em log" "$(grep -E 'possessio:(origin|client-ca|peer)' "$T/e-log.yaml")"
grep -q 'require_client_certificate: true' "$T/e-require.yaml" && grep -q 'expression: "false"' "$T/e-require.yaml" \
  && h_pass "require: exige o certificado no TLS" || h_failed "borda em require" "$(grep -E 'possessio:(origin|peer)' "$T/e-require.yaml")"
"$H_ROOT/deploy/hardening/check-edge-tls.sh" - <"$T/e-require.yaml" >/dev/null 2>&1 && h_pass "borda com prova de origem passa no check-edge-tls" || h_failed "check-edge-tls com prova de origem"
grep -q 'include_peer_certificate: false' "$T/envoy-cf.yaml" && h_pass "pela Cloudflare o certificado da conexão nunca vai ao gate" || h_failed "certificado da Cloudflare indo ao gate"
grep -q 'include_peer_certificate: true' "$T/envoy.yaml" && h_pass "clientes diretos: o certificado do aparelho continua indo ao gate" || h_failed "direto sem certificado do aparelho"
for x in 'POSSESSIO_EDGE_ORIGIN_PROOF=log' 'POSSESSIO_EDGE_CLIENT_IP=cloudflare\nPOSSESSIO_EDGE_ORIGIN_PROOF=always'; do
  { cat "$T/apps.env"; printf "$x\n"; } >"$T/bad.env"
  H_OUT=$(sh "$C/apps.sh" check "$T/bad.env" 2>&1); H_RC=$?; h_expect "recusa prova de origem inválida ($x)" 2 "ORIGIN_PROOF"
done
cmp -s "$C/lib/cloudflare-ips.txt" "$H_ROOT/go/ban/cloudflare-ips.txt" && h_pass "lista da Cloudflare igual à do Go" || h_failed "lib/cloudflare-ips.txt difere de go/ban"

echo "== fornecedor na frente (lista oficial, apps.sh refresh, provider.sh, BK-BAN23..BAN27, S-0052)"
P="$T/pconf"; mkdir -p "$P/providers"
{ cat "$C/lib/cloudflare-ips.txt"; echo 198.51.100.0/24; } >"$P/providers/cloudflare-ips.txt"
H_OUT=$(POSSESSIO_CONFIG_DIR=$P sh "$C/apps.sh" render "$T/cf.env" "$T/gate.json" "$T/envoy-up.yaml" 2>&1); H_RC=$?; h_expect "borda gerada com a lista atualizada" 0 ""
grep -q 'address_prefix: "198.51.100.0", prefix_len: 24' "$T/envoy-up.yaml" && ! grep -q '198.51.100.0' "$T/envoy-cf.yaml" \
  && h_pass "a lista atualizada no servidor decide quem fala pela Cloudflare (BK-BAN25)" || h_failed "borda ignorou a lista atualizada"
for bad in 10.0.0.0/4 'abc' '0.0.0.0/0'; do
  { cat "$C/lib/cloudflare-ips.txt"; echo "$bad"; } >"$P/providers/cloudflare-ips.txt"
  H_OUT=$(POSSESSIO_CONFIG_DIR=$P sh "$C/apps.sh" render "$T/cf.env" "$T/gate.json" "$T/envoy-bad.yaml" 2>&1); H_RC=$?
  h_expect "lista atualizada ruim ($bad) para a borda em vez de voltar a uma antiga" 1 "lista da Cloudflare"
done
H_OUT=$(sh "$C/provider.sh" --help 2>&1); H_RC=$?; h_expect "provider.sh: ajuda lista os comandos" 2 "provider.sh update"
if [ "$(id -u)" != 0 ]; then
  for c in update "timer on" "timer off"; do
    # shellcheck disable=SC2086
    H_OUT=$(POSSESSIO_CONFIG_DIR=$P sh "$C/provider.sh" $c </dev/null 2>&1); H_RC=$?; h_expect "provider.sh $c exige root" 1 "rode como root"
  done
  H_OUT=$(POSSESSIO_CONFIG_DIR=$P sh "$C/apps.sh" refresh "$T/cf.env" 2>&1); H_RC=$?; h_expect "apps.sh refresh exige root" 1 "rode como root"
else
  { cat "$C/lib/cloudflare-ips.txt"; echo 198.51.100.0/24; } >"$P/providers/cloudflare-ips.txt"
  cp "$T/envoy-cf.yaml" "$P/envoy.yaml"
  H_OUT=$(POSSESSIO_CONFIG_DIR=$P POSSESSIO_EDGE_RESTART=true sh "$C/apps.sh" refresh "$T/cf.env" 2>&1); H_RC=$?; h_expect "refresh instala a borda nova" 0 "borda atualizada"
  cmp -s "$P/envoy.yaml" "$T/envoy-up.yaml" && cmp -s "$P/envoy.yaml.prev" "$T/envoy-cf.yaml" && h_pass "refresh guarda a anterior em .prev" || h_failed "refresh sem .prev"
  H_OUT=$(POSSESSIO_CONFIG_DIR=$P POSSESSIO_EDGE_RESTART=true sh "$C/apps.sh" refresh "$T/cf.env" 2>&1); H_RC=$?; h_expect "refresh sem mudança não reinicia" 0 "sem mudança"
  cp "$T/envoy-cf.yaml" "$P/envoy.yaml"
  H_OUT=$(POSSESSIO_CONFIG_DIR=$P POSSESSIO_EDGE_RESTART=false sh "$C/apps.sh" refresh "$T/cf.env" 2>&1); H_RC=$?; h_expect "envoy que não sobe: volta a borda anterior (BK-BAN26)" 1 "a anterior voltou"
  cmp -s "$P/envoy.yaml" "$T/envoy-cf.yaml" && h_pass "borda anterior de volta" || h_failed "rollback do refresh"
fi
H_OUT=$(POSSESSIO_CONFIG_DIR=$P sh "$C/provider.sh" status 2>&1); H_RC=$?; h_expect "provider.sh status mostra a lista em uso" 0 "lista atualizada"
grep -q 'record held; die .*" 3 ;;' "$C/provider.sh" && h_pass "lista retida sai com 3 e grava a situação (BK-BAN25, BK-BAN27)" || h_failed "provider.sh sem saída 3 para lista retida"
grep -q 'apps.sh" refresh' "$C/provider.sh" && grep -q 'ban.sh" apply' "$C/provider.sh" && grep -q 'nginx -t' "$C/provider.sh" \
  && h_pass "lista nova gera de novo borda, fail2ban e nginx (BK-BAN26)" || h_failed "provider.sh não atualiza o que depende da lista"

echo "== bloqueio de atacantes (ban.sh, BK-BAN02, BK-BAN15, BK-BAN16, S-0052)"
H_OUT=$(sh "$C/ban.sh" --help 2>&1); H_RC=$?; h_expect "ajuda lista os comandos" 2 "ban.sh apply"
if [ "$(id -u)" != 0 ]; then
  for c in "apply $T/apps.env --yes" token sync "test possessio-edge"; do
    # shellcheck disable=SC2086
    H_OUT=$(POSSESSIO_CFBAN=$(command -v true) sh "$C/ban.sh" $c </dev/null 2>&1); H_RC=$?; h_expect "$c exige root" 1 "rode como root"
  done
fi
grep -q 'reload --restart' "$C/ban.sh" && h_pass "reinicia cada jail (reload simples não soma ação nova no fail2ban 1.0.2)" || h_failed "ban.sh sem reload --restart"
grep -q 'get "$j" actions' "$C/ban.sh" && grep -q '\.prev' "$C/ban.sh" && h_pass "apply guarda .prev e confere as ações de cada jail" || h_failed "apply sem .prev ou sem conferir ações"
grep -q '^TEST_IP=192.0.2.10$' "$C/ban.sh" && grep -q 'recidive' "$C/ban.sh" && h_pass "test usa o endereço de documentação e desbloqueia do recidive" || h_failed "ban.sh test fora do combinado"
! grep -Eq 'Bearer|cftoken|curl ' "$C/ban.sh" && h_pass "ban.sh não monta cabeçalho nem chama a API: o token só é lido pelo possessio-cfban" || h_failed "ban.sh toca no token"

echo "== prova de origem (cloudflare.sh, BK-BAN17..BAN22, S-0052)"
H_OUT=$(sh "$C/cloudflare.sh" --help 2>&1); H_RC=$?; h_expect "ajuda lista os comandos" 2 "origin-proof apply"
if [ "$(id -u)" != 0 ]; then
  for c in "token origin-proof" "origin-proof apply $T/apps.env --yes" "origin-proof status" "origin-proof off"; do
    # shellcheck disable=SC2086
    H_OUT=$(POSSESSIO_CFBAN=$(command -v true) sh "$C/cloudflare.sh" $c </dev/null 2>&1); H_RC=$?; h_expect "$c exige root" 1 "rode como root"
  done
fi
awk '/^rotate\(\)/,/^}/' "$C/cloudflare.sh" | awk '/restart_edge/ { r = NR } /origin enable/ { e = NR } END { exit !(r && e && r < e) }' \
  && h_pass "a CA nova entra na borda antes de a Cloudflare trocar de certificado" || h_failed "ordem do rotate"
grep -q 'a borda ainda confere o certificado' "$C/cloudflare.sh" && h_pass "off recusa enquanto a borda exige o certificado" || h_failed "off sem trava"
! grep -Eq 'Bearer|curl ' "$C/cloudflare.sh" && h_pass "cloudflare.sh não monta cabeçalho nem chama a API" || h_failed "cloudflare.sh toca no token"

rm -rf "$T"
printf '%s: %d/%d\n' "$(basename "$0")" $((H_COUNT - H_FAILS)) "$H_COUNT"
[ "$H_FAILS" -eq 0 ]
