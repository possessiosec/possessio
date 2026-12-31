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
  h_env STUB_BAD_SIG=1 run_boot sh "$C/bootstrap.sh" --bundle "$T/possessio-stack-9.9.9.tar.gz" --key "$T/lab.pub"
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
# Achados na homologação: a porta do SSH era suposta (22) e o hardening tirava o login como root sem saber
# se havia outra conta para entrar. Leitura do código, como os outros testes do assistente.
grep -q 'sshd -T' "$C/wizard.sh" && grep -q 'ui_ask POSSESSIO_SSH_PORT' "$C/wizard.sh" && ! grep -q 'ssh_port=${POSSESSIO_SSH_PORT:-22}' "$C/wizard.sh" \
  && h_pass "porta do SSH perguntada, com a porta em uso como padrão" || h_failed "porta do SSH suposta"
awk '/ui_ask POSSESSIO_SSH_PORT/{a=NR} /host-prepare.sh" harden/{h=NR} END{exit !(a && h && a<h)}' "$C/wizard.sh" \
  && h_pass "porta perguntada antes do hardening" || h_failed "porta depois do hardening"
awk '/o hardening desliga o login SSH como root/{d=NR} /host-prepare.sh" harden/{h=NR} END{exit !(d && h && d<h)}' "$C/wizard.sh" \
  && h_pass "sem outra conta além de root, para antes do hardening" || h_failed "hardening sem conferir a conta de entrada"
# Achado na homologação: a conta de entrada precisa de sudo e, quando a senha vai ser desligada, de chave própria; e a
# conferência vem antes de qualquer mudança no host (etapa 1 em diante).
awk '/nenhuma conta com sudo tem chave/{d=NR} /^ui_step 1 /{s=NR} END{exit !(d && s && d<s)}' "$C/wizard.sh" && grep -q "grep -Eqx 'sudo|wheel|admin'" "$C/wizard.sh" \
  && h_pass "conta de entrada com sudo e chave conferida antes da etapa 1" || h_failed "conferência da conta de entrada"
# Homologação no Oracle 9.8 da Magalu: cloud-user tem sudo por /etc/sudoers.d/90-cloud-init-users, sem grupo wheel, e a
# instalação parava dizendo que nenhuma conta com sudo tinha chave.
SB="$T/sudoers-bin"; mkdir -p "$SB"
printf '#!/bin/sh\necho "cloud-user adm systemd-journal"\n' >"$SB/id"
printf '#!/bin/sh\n[ "$*" = "-n -l -U cloud-user" ] && printf "User cloud-user may run the following commands:\\n    (ALL) NOPASSWD: ALL\\n"\n' >"$SB/sudo"
chmod +x "$SB/id" "$SB/sudo"
fn=$(sed -n '/^is_admin()/,/^}/p' "$C/wizard.sh"); [ -n "$fn" ] || fn=$(grep '^is_admin()' "$C/wizard.sh")
PATH="$SB:$PATH" sh -c "$fn"'
is_admin cloud-user' && h_pass "sudo dado no sudoers.d, sem grupo, conta como conta de entrada" || h_failed "sudo pelo sudoers.d não reconhecido"
printf '#!/bin/sh\nexit 1\n' >"$SB/sudo"
PATH="$SB:$PATH" sh -c "$fn"'
is_admin cloud-user' && h_failed "conta sem sudo aceita como de entrada" || h_pass "conta sem grupo e sem sudoers não conta"
# sudo -l com (ALL) só vale quando libera tudo: comando restrito, negação com "!" ou lista com outros itens não dão uma
# conta que administra o host depois do hardening.
sudo_case() { # sudo_case <linha que o sudo -l mostra> <0 se tem de contar, 1 se não>
  printf '#!/bin/sh\n[ "$*" = "-n -l -U cloud-user" ] && printf "User cloud-user may run the following commands:\\n    %s\\n"\n' "$1" >"$SB/sudo"
  PATH="$SB:$PATH" sh -c "$fn"'
is_admin cloud-user'
  [ "$?" = "$2" ] && h_pass "sudo -l '$1': $([ "$2" = 0 ] && echo conta || echo não conta)" || h_failed "sudo -l '$1'" "esperado $2"
}
sudo_case "(ALL : ALL) ALL" 0
sudo_case "(ALL) SETENV: NOPASSWD: ALL" 0
sudo_case "(ALL) NOPASSWD: /usr/bin/systemctl restart possessio" 1
sudo_case "(ALL) ALL, !/bin/su" 1
sudo_case "(ALL) /usr/bin/ALL" 1
sudo_case "(root) ALL" 1
sudo_case "(ALL) NOPASSWD: ALL # (ALL) ALL" 1
# Homologação no Rocky 9.9: dnf atualiza e pede reinício (saída 3), e a etapa 2 mostrava "erro" antes da etapa 3
# reiniciar normalmente. Reinício pedido não é erro da atualização.
! grep -q 'ui_run "atualizações aplicadas" sh "$HERE/host-prepare.sh" update' "$C/wizard.sh" && grep -q 'hp_update()' "$C/wizard.sh" \
  && h_pass "atualização dnf que pede reinício não aparece como erro" || h_failed "reinício pedido mostrado como erro na etapa 2"
grep -q 'if \[ -n "${POSSESSIO_RELEASE_DIGEST:-}" \]; then' "$C/wizard.sh" \
  && h_pass "entry.env só gravado pelo comando de entrada (o digest não se perde)" || h_failed "entry.env regravado sem o digest"
# Retomar depois do reinício pelo comando que o assistente imprime: identidade e digest guardados antes da etapa 3.
awk '/entry.env/{e=e?e:NR} /systemctl reboot/{r=NR} END{exit !(e && r && e<r)}' "$C/wizard.sh" && grep -q 'POSSESSIO_ENTRY_BUNDLE=$BUNDLE' "$C/wizard.sh" \
  && h_pass "identidade do assinante e digest guardados antes do reinício, presos ao mesmo pacote" || h_failed "retomada perde a identidade do assinante"
grep -Eq 'ssh.*-L 9440.*SUDO_USER:-root' "$C/wizard.sh" && h_failed "mensagem final sugere root@" || h_pass "mensagem final sem root@ (root perde o SSH)"
# BK-WS06: WebSocket perguntado por aplicação, desligado por padrão, aceito no arquivo de respostas e escrito no
# apps.env só no sim (sem ele a borda gerada é a de sempre).
grep -Fq "ui_ask \"POSSESSIO_APP_\${n}_WEBSOCKET\"" "$C/wizard.sh" && grep -Fq "off 'on|off'" "$C/wizard.sh" && grep -Fq 'PREFIX|WEBSOCKET)' "$C/wizard.sh" \
  && grep -Fq "if [ \"\$w\" = on ]; then printf 'POSSESSIO_APP_%s_WEBSOCKET=on" "$C/wizard.sh" \
  && h_pass "assistente pergunta o WebSocket (padrão off) e só escreve o on" || h_failed "pergunta do WebSocket no assistente"
# A borda gerada passa no check-edge-tls: os marcadores existem no modelo de produção.
grep -q '# possessio:routes-begin' "$H_ROOT/deploy/hardening/mtls/envoy-production.yaml" && grep -q '# possessio:backends-end' "$H_ROOT/deploy/hardening/mtls/envoy-production.yaml" \
  && h_pass "modelo da borda com marcadores de rotas e destinos" || h_failed "marcadores"

echo "== KMS virtual: aceite do risco (S-0045, BK-KM06, ST-474)"
rk() { H_OUT=$(env -i PATH="$PATH" "$@" sh -c ". '$C/lib/ui.sh'; UI_LOG='$T/risk.log'; ui_init; UI_INTERACTIVE=0; RISK_TEXT_FILE='$C/software-kms-risk.txt'
  . '$C/lib/software-risk.sh'; risk_ask vault-local gate-assertion '$T/risk/software-risk.json'" </dev/null 2>&1); H_RC=$?; }
rk; h_expect "sem terminal e sem aceite no arquivo de respostas: recusa" 1 "POSSESSIO_ACCEPT_SOFTWARE_KEY=DE_ACORDO"
# Homologação na Magalu: o texto sem quebra no fim colava a próxima linha do registro ("exportável.18:38:28 erro").
grep -q 'exportável\.[0-9]' <<<"$H_OUT" && h_failed "texto do risco cola na linha seguinte" "$H_OUT" || h_pass "texto do risco termina em quebra de linha"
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
# Simulador de operador: sem terminal, o aceite só era conferido na etapa 5, minutos depois de a instalação mexer no
# host. risk_precheck confere logo depois de ler as respostas; aceite já gravado (retomada) vale.
rp() { H_OUT=$(env -i PATH="$PATH" "$@" sh -c ". '$C/lib/ui.sh'; UI_LOG='$T/risk.log'; ui_init; UI_INTERACTIVE=0; RISK_TEXT_FILE='$C/software-kms-risk.txt'
  . '$C/lib/software-risk.sh'; risk_precheck vault-local '$T/risk-pre/software-risk.json'" </dev/null 2>&1); H_RC=$?; }
rp; h_expect "pré-conferência sem aceite: recusa com as duas chaves" 1 "POSSESSIO_ACCEPT_SOFTWARE_KEY=DE_ACORDO e POSSESSIO_RISK_BY"
rp POSSESSIO_ACCEPT_SOFTWARE_KEY=sim POSSESSIO_RISK_BY=ana; h_expect "pré-conferência: aceite precisa ser DE_ACORDO literal" 1 "DE_ACORDO"
rp POSSESSIO_ACCEPT_SOFTWARE_KEY=DE_ACORDO; h_expect "pré-conferência: sem quem aceita, recusa" 1 "POSSESSIO_RISK_BY"
rp POSSESSIO_ACCEPT_SOFTWARE_KEY=DE_ACORDO POSSESSIO_RISK_BY=ana; h_expect "pré-conferência com aceite: segue" 0
[ ! -e "$T/risk-pre/software-risk.json" ] && h_pass "pré-conferência não grava nada" || h_failed "pré-conferência gravou o aceite"
mkdir -p "$T/risk-pre" && cp "$T/risk/software-risk.json" "$T/risk-pre/"
rp; h_expect "pré-conferência: aceite do mesmo texto já gravado vale (retomada)" 0
cc() { H_OUT=$(env -i PATH="$PATH" "$@" sh -c ". '$C/lib/ui.sh'; UI_LOG='$T/risk.log'; ui_init; UI_INTERACTIVE=0
  ui_check_choice POSSESSIO_TLS files selfsigned" </dev/null 2>&1); H_RC=$?; }
cc POSSESSIO_TLS=self-signed; h_expect "valor fora das opções no arquivo: avisa" 1 "POSSESSIO_TLS=self-signed não é uma das opções"
cc POSSESSIO_TLS=selfsigned; h_expect "valor das opções: sem aviso" 0
cc; h_expect "sem valor no arquivo: sem aviso (vale o padrão)" 0
# No assistente, a conferência vem logo depois das respostas e antes da etapa 1 (nada mudou no host ainda).
awk '/^load_answers "\$STATE_DIR\/answers.env"/{a=NR} /risk_precheck vault-local/{p=NR} /ui_step 1 /{s=NR} END{exit !(a && p && s && a<p && p<s)}' "$C/wizard.sh" \
  && h_pass "assistente confere o aceite sem terminal antes da etapa 1" || h_failed "pré-conferência do aceite fora do lugar no assistente"
for k in TLS KMS IDP EDGE_CLIENT_IP; do
  grep -q "ui_check_choice POSSESSIO_$k " "$C/wizard.sh" && h_pass "assistente confere as opções de POSSESSIO_$k" || h_failed "assistente sem conferir POSSESSIO_$k"
done
# Toda chave aceita no arquivo de respostas (ANS_KEYS) está na tabela do guia, em cada idioma: a persona do
# simulador só descobriu as chaves e o DE_ACORDO lendo o wizard.sh e o erro da etapa 5.
inner=$(sed -n "s/^ANS_KEYS='POSSESSIO_(\(.*\))'$/\1/p" "$C/wizard.sh")
appk=$(printf '%s' "$inner" | sed -n 's/.*APP_\[1-9\]\[0-9\]{0,2}_(\([^)]*\)).*/\1/p')
keys=$( { printf '%s' "$inner" | sed 's/APP_\[1-9\]\[0-9\]{0,2}_([^)]*)//' | tr '|' '\n' | sed '/^$/d; s/^/POSSESSIO_/'; echo
  printf '%s' "$appk" | tr '|' '\n' | sed '/^$/d; s/^/POSSESSIO_APP_<n>_/'; } | sed '/^$/d')
nk=$(printf '%s\n' "$keys" | grep -c .)
for d in docs/self-install.md docs/pt-BR/self-install.md docs/es/self-install.md docs/zh-Hans/self-install.md; do
  lack=$(printf '%s\n' "$keys" | while read -r k; do grep -qF "\`$k\`" "$H_ROOT/$d" || printf ' %s' "$k"; done)
  [ "$nk" -ge 20 ] && [ -z "$lack" ] && h_pass "$d documenta as $nk chaves do arquivo de respostas" || h_failed "$d sem chaves do arquivo de respostas:$lack ($nk lidas)"
done
grep -q "grep -v '^POSSESSIO_ACCEPT_SOFTWARE_KEY='" "$C/wizard.sh" && h_pass "aceite fora do arquivo de respostas reaproveitável" || h_failed "aceite salvo nas respostas"
echo "== chave da OpenAI no assistente (BK-LLM44)"
grep -q "grep -v '^POSSESSIO_OPENAI_KEY_FILE='" "$C/wizard.sh" && h_pass "caminho da chave fora das respostas reaproveitáveis" || h_failed "caminho da chave salvo nas respostas"
awk '/não consigo ler \$POSSESSIO_OPENAI_KEY_FILE/{p=NR} /^ui_step 1 /{s=NR} END{exit !(p && s && p<s)}' "$C/wizard.sh" \
  && h_pass "arquivo da chave ilegível para antes de mudar o host" || h_failed "arquivo da chave conferido tarde"
# O bloco da etapa 5 e o que liga depois da pilha, rodados com advisor.sh falso que guarda o que recebeu.
AK="$T/ak"; mkdir -p "$AK/here" "$AK/cur/deploy/container" "$AK/state"
cat >"$AK/here/advisor.sh" <<'STUB'
#!/bin/sh
echo "$*" >>"$AK/calls"
case "$1" in key) IFS= read -r k || :; [ -n "$k" ] || exit 3; [ "${#k}" -ge 20 ] || exit 1; printf '%s' "$k" >"$AK/key" ;; apply) [ -z "${STUB_APPLY_FAIL:-}" ] ;; esac
STUB
cp "$AK/here/advisor.sh" "$AK/cur/deploy/container/advisor.sh"
{ sed -n '/^advisor_key() {/,/^# Guarda as respostas/p' "$C/wizard.sh"; echo "# ---- depois da pilha"
  sed -n '/^if done_step advisor-openai/,/^fi$/p' "$C/wizard.sh"; } | sed "s|/etc/possessio/advisor/advisor.json|$AK/advisor.json|g; s|2>/dev/tty|2>/dev/null|g; s|/dev/tty|$AK/tty|g" >"$AK/block.sh"
ak() { # ak <digitado> [VAR=valor...]: roda os dois blocos
  rm -f "$AK/calls" "$AK/key" "$AK/log" "$AK/state/state"; printf '%b' "$1" >"$AK/tty"; shift
  H_OUT=$(env AK="$AK" C="$C" "$@" sh -c '. "$C/lib/ui.sh"; UI_LOG=$AK/log; STATE_DIR=$AK/state; HERE=$AK/here; CUR=$AK/cur; ADV_KEY=$AK/key; ui_init
    done_step() { grep -qx "$1" "$STATE_DIR/state" 2>/dev/null; }; mark() { echo "$1" >>"$STATE_DIR/state"; }; die() { ui_err "$1"; exit "${2:-1}"; }
    ui_can_ask() { [ "${ASK:-1}" = 1 ]; }; . "$AK/block.sh"; exit 0' 2>&1); H_RC=$?; }
OK_KEY="sk-falsa-$(printf 'x%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16)"
ak "$OK_KEY\n"; h_expect "chave digitada: gravada, conselheira liga" 0 "chave da OpenAI gravada"
grep -q '^apply .*advisor-openai.json --yes$' "$AK/calls" && h_pass "configuração padrão aplicada depois da pilha" || h_failed "apply não chamado" "$(cat "$AK/calls")"
! grep -q "$OK_KEY" "$AK/calls" "$AK/log" && ! printf '%s' "$H_OUT" | grep -q "$OK_KEY" && h_pass "chave fora de argumento, registro e tela" || h_failed "chave vazou"
ak "\n"; h_expect "Enter pula sem erro" 0 "sem chave, fica desligada"
! grep -q '^apply' "$AK/calls" && h_pass "sem chave nada é ligado" || h_failed "apply sem chave"
ak "curta\n"; h_expect "três recusas: segue sem a conselheira" 0 "a instalação segue sem"
ak "" ASK=0; h_expect "sem terminal e sem arquivo: nem pergunta" 0 ""
[ ! -e "$AK/calls" ] && h_pass "advisor.sh não é chamado sem terminal" || h_failed "advisor.sh chamado sem terminal"
printf '%s' "$OK_KEY" >"$AK/keyfile"
ak "" ASK=0 POSSESSIO_OPENAI_KEY_FILE="$AK/keyfile"; [ "$H_RC" = 0 ] && grep -q '^apply' "$AK/calls" && h_pass "chave lida do arquivo indicado" || h_failed "chave por arquivo" "$H_OUT"
ak "$OK_KEY\n" STUB_APPLY_FAIL=1; h_expect "falha ao ligar vira aviso, instalação segue" 0 "a proteção não depende dela"
echo '{}' >"$AK/advisor.json"; ak "$OK_KEY\n"
! grep -q '^apply' "$AK/calls" && h_pass "configuração que já existe não é trocada" || h_failed "apply por cima da configuração existente"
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
# Limites L7 (S-0029): baldes e camada de postura uma vez na borda; chaves dos baldes em cada host virtual e teto de
# concorrência em cada destino de aplicação, copiados do modelo.
l7n() { grep -c "# possessio-l7:begin $1\$" "$T/envoy.yaml"; }
[ "$(l7n vhost)" = 2 ] && [ "$(l7n backend-breakers)" = 2 ] && [ "$(l7n pre-auth)" = 1 ] && [ "$(l7n post-auth)" = 1 ] \
  && [ "$(l7n runtime)" = 1 ] && grep -q 'disk_layer: { symlink_root: /etc/envoy/runtime/current, subdirectory: envoy }' "$T/envoy.yaml" \
  && h_pass "borda com os limites L7 por aplicação" || h_failed "limites L7 na borda" "$(grep -n 'possessio-l7:begin' "$T/envoy.yaml")"
grep -q '"id":"api","match":"/api/\*\*","origin":"https://api.example.com","backend":"api","require":"dpop"}' "$T/gate.json" \
  && grep -q '"id":"dvwa","match":"/\*\*".*"mode":"monitor","owner":"sec@example.com"' "$T/gate.json" \
  && h_pass "uma rota por aplicação, modo e dono do arquivo" || h_failed "rotas do gate" "$(cat "$T/gate.json")"
# O gate escolhe a rota por host e caminho: duas aplicações em hosts diferentes podem usar a raiz (ensaio amd64:
# DVWA e Juice Shop). O mesmo caminho no mesmo host continua recusado.
sed 's#^POSSESSIO_APP_2_PREFIX=/api$#POSSESSIO_APP_2_PREFIX=/#' "$T/apps.env" >"$T/raiz2.env"
H_OUT=$(sh "$C/apps.sh" render "$T/raiz2.env" "$T/gate-raiz2.json" "$T/envoy-raiz2.yaml" 2>&1); H_RC=$?
h_expect "mesma raiz em dois hosts aceita" 0 ""
grep -q '"id":"api","match":"/\*\*","origin":"https://api.example.com"' "$T/gate-raiz2.json" \
  && grep -q '"id":"dvwa","match":"/\*\*","origin":"https://dvwa.example.com"' "$T/gate-raiz2.json" \
  && h_pass "cada rota da raiz leva a origem do próprio host" || h_failed "rotas da raiz em dois hosts" "$(cat "$T/gate-raiz2.json")"
sed 's#^POSSESSIO_APP_2_PREFIX=/api$#POSSESSIO_APP_2_PREFIX=/#; s#^POSSESSIO_APP_2_HOST=api.example.com$#POSSESSIO_APP_2_HOST=DVWA.example.com#' "$T/apps.env" >"$T/raiz1.env"
H_OUT=$(sh "$C/apps.sh" render "$T/raiz1.env" "$T/gate-raiz1.json" "$T/envoy-raiz1.yaml" 2>&1); H_RC=$?
h_expect "mesmo caminho no mesmo host recusado" 2 "repetido"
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
for c in 's/MODE=enforce/MODE=block/' 's/:8443/:70000/' 's/PREFIX=\/api/PREFIX=\//; s/APP_2_HOST=api.example.com/APP_2_HOST=dvwa.example.com/' 's/APP_2_NAME=api/APP_2_NAME=dvwa/' '/APP_1_OWNER/d' \
         's/2026-12-15/2027-01-15/' 's/PLATFORM=iis-aspnet/PLATFORM=iis/' 's/PLATFORM=iis-aspnet/PLATFORM=iis-aspnet,x/' 's/dvwa.example.com/dvwa.example.com;id/' 's/^POSSESSIO_APPS=2/POSSESSIO_APPS=2\nPOSSESSIO_TLS_KEY=x/'; do
  sed "$c" "$T/apps.env" >"$T/bad.env"
  H_OUT=$(sh "$C/apps.sh" check "$T/bad.env" 2>&1); H_RC=$?; h_expect "recusa arquivo inválido ($c)" 2 "apps:"
done
if [ "$(id -u)" != 0 ]; then H_OUT=$(sh "$C/apps.sh" apply "$T/apps.env" --yes 2>&1); H_RC=$?; h_expect "apply exige root" 1 "rode como root"; fi

echo "== promote e demote (BK-CD81)"
M="$T/mode"; mkdir -p "$M/gate-log"; cp "$T/apps.env" "$M/apps.env"
m() { H_OUT=$(POSSESSIO_CONFIG_DIR="$M" sh "$C/apps.sh" "$@" 2>&1); H_RC=$?; }
m promote dvwa --print; h_expect "promote --print mostra o arquivo novo" 0 "POSSESSIO_APP_1_MODE=enforce"
printf '%s\n' "$H_OUT" >"$M/new.env"
[ "$(diff "$T/apps.env" "$M/new.env" | grep -c '^[<>]')" = 2 ] && h_pass "promote muda só a linha do modo" || h_failed "diferença do promote" "$(diff "$T/apps.env" "$M/new.env")"
cmp -s "$T/apps.env" "$M/apps.env" && h_pass "--print não muda o arquivo em vigor" || h_failed "--print gravou"
sh "$C/apps.sh" render "$M/new.env" "$M/gate.json" "$M/envoy.yaml" >/dev/null 2>&1 && grep '"id":"dvwa"' "$M/gate.json" | grep -vq '"mode"'  \
  && h_pass "o arquivo do promote gera o gate com a rota em enforce (sem mode: o padrão)" || h_failed "render do promote" "$(grep dvwa "$M/gate.json")"
cp "$M/new.env" "$M/apps.env"; m demote dvwa --days 7 --print
h_expect "demote --print volta a monitor" 0 "POSSESSIO_APP_1_MODE=monitor"
printf '%s\n' "$H_OUT" >"$M/back.env"
H_OUT=$(sh "$C/apps.sh" check "$M/back.env" 2>&1); H_RC=$?; h_expect "o arquivo do demote é válido (dono e prazo novos)" 0 "válidas"
grep -q "^POSSESSIO_APP_1_SET_AT=$(date -u +%Y-%m-%dT)" "$M/back.env" && h_pass "observação nova começa hoje" || h_failed "SET_AT" "$(grep APP_1 "$M/back.env")"
sed '/APP_1_OWNER/d' "$M/new.env" >"$M/apps.env"; m demote dvwa --print; h_expect "demote sem dono é recusado" 2 "precisa de dono"
m demote dvwa --owner sec@example.com --print; h_expect "demote com --owner" 0 "POSSESSIO_APP_1_OWNER=sec@example.com"
{ cat "$M/new.env"; echo POSSESSIO_APP_1_RELAY=block; } >"$M/apps.env"; m demote dvwa --print
h_expect "demote tira o segundo salto do bloqueio" 0 "POSSESSIO_APP_1_RELAY=observe"
m promote --all --print; [ "$(grep -c '_MODE=enforce' <<<"$H_OUT")" = 2 ] && h_pass "--all pega todas" || h_failed "--all" "$H_OUT"
m promote nada --print; h_expect "aplicação que não existe" 2 "não há aplicação"
m demote dvwa --days 31 --print; h_expect "prazo acima de 30 dias" 2 "1 a 30"
m promote dvwa --days 3 --print; h_expect "promote não tem prazo" 2 "promote APP"
m promote 'dvwa;id' --print; h_expect "nome com caractere proibido" 2 "promote APP"
if [ "$(id -u)" != 0 ]; then m promote dvwa --yes; h_expect "promote exige root" 1 "rode como root"; fi

echo "== volta exata do promote e do demote (apps.sh undo, BK-CD81)"
# O apply de verdade exige root e Docker: o do teste só instala o arquivo, como o apply faz (install copia os bytes).
U="$T/undo"; mkdir -p "$U"
printf '#!/bin/sh\n[ "$1" = apply ] && cp "$2" "$POSSESSIO_CONFIG_DIR/apps.env"\n' >"$U/apply"; chmod +x "$U/apply"
u() { H_OUT=$(POSSESSIO_CONFIG_DIR="$U" POSSESSIO_APPS_APPLY="$U/apply" POSSESSIO_DATA_DIR="$U" sh "$C/apps.sh" "$@" 2>&1); H_RC=$?; }
same() { cmp -s "$T/apps.env" "$U/apps.env"; }
# bloqueio parcial: dvwa em observação com dono e prazo, api em bloqueio
cp "$T/apps.env" "$U/apps.env"
u promote --all --force; h_expect "promote --all aplica e diz como voltar" 0 "apps.sh undo"
grep -q '^POSSESSIO_APP_1_MODE=enforce' "$U/apps.env" && h_pass "dvwa em bloqueio" || h_failed "promote não aplicou" "$(cat "$U/apps.env")"
cp "$U/apps.env" "$U/promoted"
u promote --all --force; h_expect "segundo promote seguido não muda nada" 0 "nada a mudar"
cmp -s "$U/apps.env" "$U/promoted" && cmp -s "$U/apps.env.undo" "$T/apps.env" && h_pass "o segundo promote não troca a volta" || h_failed "a volta mudou no segundo promote"
u undo --yes; h_expect "undo volta" 0 "de volta"
same && h_pass "undo devolve o apps.env byte a byte (modo, dono e prazo de dvwa; api em bloqueio)" || h_failed "undo diferente" "$(diff "$T/apps.env" "$U/apps.env")"
u undo --yes; h_expect "segundo undo seguido não faz nada" 0 "nada a desfazer"
same && h_pass "o segundo undo não mexe no arquivo" || h_failed "o segundo undo mexeu"
u demote api --owner ops@example.com --yes; h_expect "demote de quem estava em bloqueio" 0 "apps.sh undo"
grep -q '^POSSESSIO_APP_2_MODE=monitor' "$U/apps.env" && grep -q '^POSSESSIO_APP_2_OWNER=' "$U/apps.env" && h_pass "api em observação com dono" || h_failed "demote" "$(cat "$U/apps.env")"
u undo --yes; same && h_pass "undo do demote devolve api ao bloqueio sem dono nem prazo" || h_failed "undo do demote" "$(diff "$T/apps.env" "$U/apps.env")"
# O demote que a console prepara para aplicação sem dono leva um marcador no lugar do e-mail (promote.go): o admin troca
# pelo dele; rodado como está, falha fechado e não mexe em nada.
ph=$(sed -n 's/^[[:space:]]*ownerPlaceholder[[:space:]]*=[[:space:]]*"\(.*\)"$/\1/p' "$H_ROOT/go/console/promote.go")
[ -n "$ph" ] && h_pass "marcador do e-mail lido da console ($ph)" || h_failed "marcador não achado em promote.go"
u demote api --owner "$ph" --yes; h_expect "demote com o marcador literal é recusado" 2 "dono inválido"
same && [ ! -e "$U/apps.env.undo" ] && h_pass "a recusa do marcador não mexe no arquivo nem cria volta" || h_failed "a recusa do marcador mexeu" "$(diff "$T/apps.env" "$U/apps.env")"
u promote dvwa --force; echo "# mudança do admin" >>"$U/apps.env"; cp "$U/apps.env" "$U/edited"
u undo --yes; h_expect "undo recusa se o apps.env mudou depois" 1 "mudou depois"
cmp -s "$U/apps.env" "$U/edited" && h_pass "a recusa não mexe no arquivo" || h_failed "a recusa mexeu"
cp "$T/apps.env" "$U/apps.env"; u undo --yes; h_expect "arquivo já igual ao de antes" 0 "nada a desfazer"
[ ! -e "$U/apps.env.undo" ] && h_pass "a volta usada é apagada" || h_failed "a volta ficou"
u undo --bogus; h_expect "opção desconhecida do undo" 2 "undo"

echo "== promote com pouca observação (BK-CD81, ST-1195)"
cp "$T/apps.env" "$U/apps.env"; rm -f "$U/apps.env.undo" "$U/apps.env.undo.after"
u promote dvwa --yes; h_expect "sem log do gate, --yes recusa e diz o mínimo" 1 "dvwa(0) pedidos no log do gate; o mínimo é 1000"
same && h_pass "a recusa não mexe no apps.env" || h_failed "a recusa mexeu"
mkdir -p "$U/gate-log"; for i in 1 2 3 4 5; do d=allow; [ "$i" -le 3 ] && d=monitor-allow; echo "{\"route\":\"dvwa\",\"decision\":\"$d\"}"; done >"$U/gate-log/decisions.log"
echo '{"route":"api","decision":"allow"}' >>"$U/gate-log/decisions.log"
u promote dvwa --yes; h_expect "com 5 pedidos, --yes recusa com o número e o mínimo" 1 "dvwa(5) pedidos no log do gate; o mínimo é 1000"
printf '%s' "$H_OUT" | grep -q "dvwa: 3 de 5 pedidos" && h_pass "mostra quantos seriam recusados" || h_failed "contagem" "$H_OUT"
same && h_pass "nada mudou" || h_failed "mudou"
h_env POSSESSIO_PROMOTE_MIN_REQUESTS=5 u promote dvwa --yes; h_expect "com o mínimo atingido, --yes promove" 0 "dvwa em bloqueio"
u undo --yes; same || h_failed "undo depois do mínimo"
h_env POSSESSIO_PROMOTE_MIN_REQUESTS=x u promote dvwa --yes; h_expect "mínimo que não é número" 2 "deve ser um número"
u promote dvwa --force; h_expect "--force promove abaixo do mínimo e avisa" 0 "ATENÇÃO"
printf '%s' "$H_OUT" | grep -q -- "--force: promovendo assim mesmo" && h_pass "--force diz que promoveu assim mesmo" || h_failed "--force" "$H_OUT"
u undo --yes; same && h_pass "undo depois do --force" || h_failed "undo depois do --force"
u demote dvwa --force --print; h_expect "--force só existe no promote" 2 "promote APP"
if [ "$(id -u)" != 0 ]; then H_OUT=$(POSSESSIO_CONFIG_DIR="$U" sh "$C/apps.sh" undo --yes 2>&1); H_RC=$?; h_expect "undo exige root" 1 "rode como root"; fi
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

echo "== aplicação no próprio host da proteção: firewall (apps.sh host-fw, BK-CD73, ST-1150)"
FW="$T/fw"; mkdir -p "$FW/bin" "$FW/ufw" "$FW/fwd" "$FW/conf"
{ echo 'POSSESSIO_APPS=6'; i=1
  for a in loja:http://203.0.113.5:8080:off api:https://172.19.0.1:observe nome:http://app.local:9000:off ext:http://10.0.0.10:off lo:http://127.0.0.1:3000:off srvname:http://srv:81:off; do
    nm=${a%%:*}; r=${a##*:}; up=${a#*:}; up=${up%:*}
    printf 'POSSESSIO_APP_%s_NAME=%s\nPOSSESSIO_APP_%s_HOST=%s.example.com\nPOSSESSIO_APP_%s_UPSTREAM=%s\nPOSSESSIO_APP_%s_PREFIX=/%s\nPOSSESSIO_APP_%s_OWNER=sec@example.com\nPOSSESSIO_APP_%s_SET_AT=2026-12-01T00:00:00Z\nPOSSESSIO_APP_%s_EXPIRES=2026-12-15T00:00:00Z\nPOSSESSIO_APP_%s_RELAY=%s\n' \
      "$i" "$nm" "$i" "$nm" "$i" "$up" "$i" "$nm" "$i" "$i" "$i" "$i" "$r"
    i=$((i + 1)); done; } >"$FW/apps.env"
cat >"$FW/bin/hostname" <<'STUB'
#!/bin/sh
case "${1:-}" in -I) echo "203.0.113.5 10.9.9.9 " ;; -f) echo srv.example.net ;; *) echo srv ;; esac
STUB
cat >"$FW/bin/getent" <<'STUB'
#!/bin/sh
[ "$2" = app.local ] && echo "203.0.113.5     STREAM app.local"; :
STUB
cat >"$FW/bin/id" <<'STUB'
#!/bin/sh
echo 0
STUB
# Redes: n1 (pública da borda, 172.18), nint (interna), n2 (saída do relay, 172.19); gateways 172.18.0.1 e 172.19.0.1.
cat >"$FW/bin/docker" <<'STUB'
#!/bin/sh
case "$*" in
  "network ls -q") echo n1; echo nint; echo n2 ;;
  "network inspect -f {{range .IPAM.Config}}{{.Gateway}} {{end}} n1") echo "172.18.0.1 " ;;
  "network inspect -f {{range .IPAM.Config}}{{.Gateway}} {{end}} n2") echo "172.19.0.1 " ;;
  "network inspect -f {{range .IPAM.Config}}{{.Gateway}} {{end}} nint") echo "172.30.0.1 " ;;
  "ps -q --filter label=possessio.component=envoy") [ -n "${STUB_NO_CT:-}" ] || echo cenvoy ;;
  "ps -q --filter label=possessio.component=relay --filter label=possessio.app=api") [ -n "${STUB_NO_CT:-}" ] || echo crelay ;;
  "inspect -f {{range .NetworkSettings.Networks}}{{.NetworkID}} {{end}} cenvoy") echo "n1 nint " ;;
  "inspect -f {{range .NetworkSettings.Networks}}{{.NetworkID}} {{end}} crelay") echo "n2 " ;;
  "network inspect -f {{if not .Internal}}{{range .IPAM.Config}}{{.Subnet}} {{end}}{{end}} n1") echo "172.18.0.0/16 " ;;
  "network inspect -f {{if not .Internal}}{{range .IPAM.Config}}{{.Subnet}} {{end}}{{end}} n2") echo "172.19.0.0/16 fd00::/64 " ;;
  "network inspect -f {{if not .Internal}}{{range .IPAM.Config}}{{.Subnet}} {{end}}{{end}} nint") echo "" ;;
esac
STUB
cat >"$FW/ufw/ufw" <<'STUB'
#!/bin/sh
case "$1" in
  status) [ -n "${STUB_UFW_OFF:-}" ] && echo "Status: inactive" || echo "Status: active" ;;
  *) echo "$*" >>"$FWLOG"; [ -z "${STUB_FW_FAIL:-}" ] ;;
esac
STUB
cat >"$FW/fwd/firewall-cmd" <<'STUB'
#!/bin/sh
case "$1" in
  --state) echo running ;;
  *) echo "$*" >>"$FWLOG"; [ -z "${STUB_FW_FAIL:-}" ] ;;
esac
STUB
chmod +x "$FW"/bin/* "$FW/ufw/ufw" "$FW/fwd/firewall-cmd"
hf() { # hf <dir do firewall> [--apply] [VAR=valor...]
  d=$1; shift; ap=""; [ "${1:-}" = --apply ] && { ap=--apply; shift; }; rm -f "$FW/log"
  H_OUT=$(env PATH="$FW/bin:$d:$PATH" FWLOG="$FW/log" POSSESSIO_CONFIG_DIR="$FW/conf" "$@" sh "$C/apps.sh" host-fw "$FW/apps.env" $ap 2>&1); H_RC=$?; }
hf "$FW/ufw"; h_expect "mostra a regra da aplicação no host (IP da interface, borda sem relay)" 0 "sudo ufw allow proto tcp from 172.18.0.0/16 to any port 8080 comment possessio-app-loja"
for w in "from 172.19.0.0/16 to any port 443 comment possessio-app-api" "from 172.18.0.0/16 to any port 9000 comment possessio-app-nome" \
  "from 172.18.0.0/16 to any port 81 comment possessio-app-srvname" "lo aponta para 127.0.0.1, que dentro do contêiner é o próprio contêiner"; do
  case "$H_OUT" in *"$w"*) h_pass "aviso: $w" ;; *) h_failed "faltou: $w" "$H_OUT" ;; esac
done
case "$H_OUT" in *possessio-app-ext*|*fd00*|*172.30*|*"port 3000"*) h_failed "regra demais (destino externo, IPv6, rede interna ou loopback)" "$H_OUT" ;; *) h_pass "só os destinos deste host, só a rede IPv4 por onde a aplicação sai" ;; esac
[ ! -e "$FW/log" ] && h_pass "sem --apply o firewall não muda" || h_failed "show mexeu no firewall" "$(cat "$FW/log")"
hf "$FW/ufw" --apply; h_expect "apply libera e diz o que fez" 0 "liberei no ufw só a rede dos contêineres 172.18.0.0/16 para a porta 8080/tcp"
[ "$(grep -c '^allow proto tcp from 172.1[89].0.0/16 to any port [0-9]* comment possessio-app-' "$FW/log")" = 4 ] && h_pass "quatro regras, cada uma restrita à origem e à porta" || h_failed "regras aplicadas" "$(cat "$FW/log")"
hf "$FW/ufw" --apply POSSESSIO_HOST_FW=off; h_expect "POSSESSIO_HOST_FW=off: só mostra" 0 "sudo ufw allow proto tcp from 172.18.0.0/16"
[ ! -e "$FW/log" ] && h_pass "desligado pelo ambiente não mexe no firewall" || h_failed "mexeu com off"
echo POSSESSIO_HOST_FW=off >"$FW/conf/host.env"; hf "$FW/ufw" --apply; rm -f "$FW/conf/host.env"
[ ! -e "$FW/log" ] && case "$H_OUT" in *"sudo ufw allow"*) true ;; *) false ;; esac && h_pass "desligado em host.env, sem deploy" || h_failed "host.env off ignorado" "$H_OUT"
hf "$FW/ufw" --apply STUB_FW_FAIL=1; h_expect "firewall recusou: avisa com a regra, apply não falha" 0 "o ufw recusou a regra; aplique à mão"
hf "$FW/ufw" STUB_UFW_OFF=1; case "$H_OUT" in *ufw*) h_failed "aviso de firewall com ufw inativo" "$H_OUT" ;; *127.0.0.1*) h_pass "ufw inativo: só o aviso do loopback" ;; *) h_failed "loopback sem aviso" "$H_OUT" ;; esac
hf "$FW/ufw" STUB_NO_CT=1; h_expect "sem os contêineres: diz que não achou a rede" 0 "não achei a rede dos contêineres"
case "$H_OUT" in *"sudo ufw"*) h_failed "regra sem a rede de origem" "$H_OUT" ;; *) h_pass "nunca libera sem a origem" ;; esac
hf "$FW/fwd" --apply; h_expect "firewalld: libera" 0 "liberei no firewalld"
grep -q '^--permanent --add-rich-rule=rule family="ipv4" source address="172.19.0.0/16" port port="443" protocol="tcp" accept$' "$FW/log" && grep -q '^--reload$' "$FW/log" \
  && h_pass "firewalld: regra rica restrita à origem e à porta, recarregada" || h_failed "firewalld" "$(cat "$FW/log")"
hf "$FW/fwd"; h_expect "firewalld: mostra a regra exata" 0 "sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"172.18.0.0/16\" port port=\"8080\" protocol=\"tcp\" accept' && firewall-cmd --reload"
if [ "$(id -u)" != 0 ]; then H_OUT=$(sh "$C/apps.sh" host-fw "$FW/apps.env" --apply 2>&1); H_RC=$?; h_expect "host-fw --apply exige root" 1 "rode como root"; fi
awk '/echo "apps: aplicado; anterior guardada/{a=NR} /^    host_fw apply$/{h=NR} END{exit !(a && h == a + 1)}' "$C/apps.sh" && h_pass "apps.sh apply confere o firewall depois de subir" || h_failed "apply sem host_fw"
awk '/^mark started$/{m=NR} /apps.sh" host-fw \/etc\/possessio\/apps.env --apply/{h=NR} END{exit !(m && h > m)}' "$C/wizard.sh" && h_pass "o assistente confere depois da pilha de pé" || h_failed "assistente sem host-fw"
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

echo "== subdomínio isca (apps.sh, cloudflare.sh, compose.trap.yaml, BK-TRAP02, BK-TRAP05, BK-TRAP06, BK-TRAP08, BK-TRAP10, BK-TRAP21, S-0066)"
grep -q 'expression: "false"  # possessio:trap-log' "$T/envoy.yaml" && ! grep -q 'possessio_trap' "$T/envoy.yaml" \
  && h_pass "sem isca: nenhum host virtual da isca e o log da isca desligado" || h_failed "borda sem isca" "$(grep -n trap "$T/envoy.yaml")"
cp "$T/apps.env" "$T/trap.env"; printf 'POSSESSIO_EDGE_CLIENT_IP=cloudflare\nPOSSESSIO_EDGE_TRAP_HOST=staging.example.com\n' >>"$T/trap.env"
H_OUT=$(sh "$C/apps.sh" render "$T/trap.env" "$T/gate-trap.json" "$T/envoy-trap.yaml" 2>&1); H_RC=$?; h_expect "isca: gera a borda" 0 ""
awk '/- name: possessio_trap$/ { v = 1 } v && /domains: \["staging.example.com", "staging.example.com:8443"\]/ { d = 1 } v && /ExtAuthzPerRoute/ { a = 1 } v && /route: \{ cluster: possessio_trap/ { r = 1 } v && /cluster: app_/ { bad = 1 } v && /possessio:routes-end/ { exit } END { exit !(d && a && r && !bad) }' "$T/envoy-trap.yaml" \
  && h_pass "isca: host virtual só do nome, sem gate, levado à jaula e nunca a uma aplicação (ST-965)" || h_failed "host virtual da isca" "$(grep -n -A3 possessio_trap "$T/envoy-trap.yaml" | head -40)"
grep -q "value: \"%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%\" }" "$T/envoy-trap.yaml" && grep -q 'append_action: OVERWRITE_IF_EXISTS_OR_ADD' "$T/envoy-trap.yaml" \
  && h_pass "isca: a borda sempre reescreve o endereço que manda à jaula (ST-967)" || h_failed "cabeçalho da isca"
grep -q "expression: \"xds.virtual_host_name == 'possessio_trap'\"  # possessio:trap-log" "$T/envoy-trap.yaml" && ! grep -q 'staging.example.com' "$T/gate-trap.json" \
  && h_pass "isca: linha da isca no log de recusas; o nome nunca entra nas rotas do gate" || h_failed "log da isca"
"$H_ROOT/deploy/hardening/check-edge-tls.sh" - <"$T/envoy-trap.yaml" >/dev/null 2>&1 && h_pass "borda com isca passa no check-edge-tls" || h_failed "check-edge-tls com isca"
sed -n '/- name: dvwa$/,/cluster: app_dvwa/p' "$T/envoy-trap.yaml" | grep -q 'route: { cluster: possessio_trap' && [ "$(grep -c '^    - name: possessio_trap$' "$T/envoy-trap.yaml")" = 1 ] \
  && h_pass "isca em jail: .env e .git das aplicações também vão à jaula, um cluster só (BK-TRAP24, ST-1187)" || h_failed "arquivos sensíveis com a isca"
for v in off notfound; do
  { cat "$T/trap.env"; echo "POSSESSIO_EDGE_SECRET_FILES=$v"; } >"$T/trap-sec.env"
  H_OUT=$(sh "$C/apps.sh" render "$T/trap-sec.env" "$T/gate-trap.json" "$T/envoy-trap-sec.yaml" 2>&1); H_RC=$?
  [ "$H_RC" = 0 ] && ! sed -n '/- name: dvwa$/,/cluster: app_dvwa/p' "$T/envoy-trap-sec.yaml" | grep -q 'cluster: possessio_trap' \
    && h_pass "isca em jail com arquivos sensíveis em $v: a escolha do arquivo vence" || h_failed "arquivos sensíveis $v com a isca" "$H_OUT"
done
# BK-TRAP24, ST-1188: em cada aplicação, o único caminho à jaula é a expressão dos arquivos sensíveis (SQLi, scanner e
# login forçado nunca casam: go/deceive/zone/secrets_edge_test.go), sem método, cabeçalho nem outra rota; a rota não tem
# volta para a aplicação (nem retry, espelho, peso ou reescrita) e casa qualquer método (HEAD e OPTIONS também vão).
SRE=$(sed -n "s/^SECRET_RE='\(.*\)'\$/\1/p" "$C/apps.sh")
for a in dvwa api; do
  M=$(sed -n "/- name: $a\$/,/cluster: app_$a/p" "$T/envoy-trap.yaml" | awk '/- match:/ { m = $0 } /cluster: possessio_trap/ { print m }')
  B=$(sed -n "/- name: $a\$/,/cluster: app_$a/p" "$T/envoy-trap.yaml" | awk 'index($0, "- match: { safe_regex:") { b = 1 } b && /- match: \{ prefix/ { exit } b')
  if [ -n "$SRE" ] && [ "$M" = "                        - match: { safe_regex: { regex: '$SRE' } }" ] && [ "$(printf '%s\n' "$B" | grep -c 'cluster:')" = 1 ] \
    && ! printf '%s\n' "$B" | grep -Eq 'retry_policy|request_mirror|weighted_clusters|cluster_header|cluster: app_|host_rewrite|prefix_rewrite|regex_rewrite|headers: \['; then
    h_pass "isca em jail ($a): só a expressão dos arquivos sensíveis vai à jaula, sem volta para a aplicação (ST-1188)"
  else
    h_failed "rota da jaula em $a" "$M
$B"
  fi
done
# BK-TRAP24: off com a isca é a borda de antes: a mesma, só sem a rota dos arquivos sensíveis; o gate não muda.
{ cat "$T/trap.env"; echo "POSSESSIO_EDGE_SECRET_FILES=off"; } >"$T/trap-off.env"
H_OUT=$(sh "$C/apps.sh" render "$T/trap-off.env" "$T/gate-trap-off.json" "$T/envoy-trap-off.yaml" 2>&1); H_RC=$?
awk '/# Arquivo sensível \(S-0066, BK-TRAP13\)/ { s = 1 } s && /- match: \{ prefix: "\/" \}/ { s = 0 } !s' "$T/envoy-trap.yaml" >"$T/envoy-trap-strip.yaml"
if [ "$H_RC" = 0 ] && cmp -s "$T/envoy-trap-strip.yaml" "$T/envoy-trap-off.yaml" && cmp -s "$T/gate-trap.json" "$T/gate-trap-off.json" \
  && ! cmp -s "$T/envoy-trap.yaml" "$T/envoy-trap-off.yaml"; then
  h_pass "isca em jail com off: a borda de antes, byte a byte, sem a rota dos arquivos sensíveis"
else
  h_failed "off com a isca não é a borda de antes" "$H_OUT$(diff "$T/envoy-trap-strip.yaml" "$T/envoy-trap-off.yaml" | head -20)"
fi
printf 'POSSESSIO_EDGE_TRAP_MODE=static\n' >>"$T/trap.env"
H_OUT=$(sh "$C/apps.sh" render "$T/trap.env" "$T/gate-trap.json" "$T/envoy-trap-st.yaml" 2>&1); H_RC=$?; h_expect "isca static: gera a borda" 0 ""
grep -q 'direct_response: { status: 404' "$T/envoy-trap-st.yaml" && ! grep -q 'cluster: possessio_trap' "$T/envoy-trap-st.yaml" \
  && h_pass "isca static: 404 da própria borda, sem jaula" || h_failed "isca static"
for bad in honeypot.example.com isca.example.com example.com Staging.example.com api.example.com '*.example.com'; do
  cp "$T/apps.env" "$T/trap-bad.env"; printf 'POSSESSIO_EDGE_TRAP_HOST=%s\n' "$bad" >>"$T/trap-bad.env"
  H_OUT=$(sh "$C/apps.sh" check "$T/trap-bad.env" 2>&1); H_RC=$?; h_expect "isca recusada: $bad" 2 ""
done
cp "$T/apps.env" "$T/trap-bad.env"; printf 'POSSESSIO_EDGE_TRAP_MODE=static\n' >>"$T/trap-bad.env"
H_OUT=$(sh "$C/apps.sh" check "$T/trap-bad.env" 2>&1); H_RC=$?; h_expect "modo da isca sem nome é recusado" 2 "só com POSSESSIO_EDGE_TRAP_HOST"
H_OUT=$(sh "$C/cloudflare.sh" --help 2>&1); H_RC=$?; h_expect "cloudflare.sh lista os comandos da isca" 2 "trap apply"
grep -q 'trap check -env "$f" -apps "$CONF/apps.env"' "$C/cloudflare.sh" && h_pass "trap apply confere antes que a borda serve o mesmo nome" || h_failed "trap apply sem conferir a borda"
FAKE=$(mktemp -d); printf '#!/bin/sh\necho "$@"\n' >"$FAKE/cfban"; chmod +x "$FAKE/cfban"
H_OUT=$(POSSESSIO_CFBAN="$FAKE/cfban" POSSESSIO_CONFIG_DIR=/etc/x sh "$C/cloudflare.sh" trap suggest -n 3 2>&1); H_RC=$?
h_expect "trap suggest passa apps.env, zona e token ao ajudante (BK-TRAP21)" 0 "trap suggest -apps /etc/x/apps.env -env /etc/x/cloudflare-trap.env -ban /etc/x/ban.env -token /etc/x/secrets/cloudflare-trap.token -n 3"
rm -rf "$FAKE"
grep -q 'cloudflare-trap.token' "$C/cloudflare.sh" && ! grep -q 'cloudflare-trap.token' "$C/ban.sh" && h_pass "token de DNS próprio, fora do ban.sh" || h_failed "token da isca"
CT="$H_ROOT/deploy/hardening/compose/compose.trap.yaml"
grep -q 'trap: { internal: true }' "$CT" && awk '/^  trap:$/ { s = 1 } s && /networks:/ { print; exit }' "$CT" | grep -q 'networks: \[trap\]' \
  && h_pass "jaula só na rede interna trap (ST-966)" || h_failed "rede da jaula"
grep -q 'POSSESSIO_TRAP:-off' "$H_ROOT/deploy/hardening/compose/start.sh" && grep -q 'compose.trap.yaml' "$H_ROOT/deploy/hardening/compose/start.sh" \
  && h_pass "start.sh só soma a jaula com POSSESSIO_TRAP=on" || h_failed "start.sh sem POSSESSIO_TRAP"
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
# Com duas aplicações cada serviço começa a própria linha: a substituição $(...) come a quebra final de cada um e o
# segundo colava no "deploy:" do primeiro (YAML inválido, start.sh recusava o compose; ensaio amd64).
[ "$(grep -c '^  relay-[a-z0-9-]*:$' "$T/compose.relay.yaml")" = 2 ] && ! grep -q '}  *relay-' "$T/compose.relay.yaml" \
  && h_pass "dois relays: cada serviço na própria linha do compose" || h_failed "serviços relay colados" "$(grep -n 'relay-' "$T/compose.relay.yaml")"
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
# O assistente sobe a pilha com o start.sh (barra de progresso, relays depois do JWKS); no fim o serviço
# possessio-stack tem de ficar ativo, senão o systemctl stop do backup não para nada (homologação v0.1.17).
a=$(grep -n '^mark started' "$C/wizard.sh" | cut -d: -f1); b=$(grep -n 'systemctl start possessio-stack' "$C/wizard.sh" | head -1 | cut -d: -f1)
[ -n "$a" ] && [ -n "$b" ] && [ "$b" -lt "$a" ] && h_pass "o assistente deixa o serviço possessio-stack ativo antes de marcar a etapa" \
  || h_failed "o assistente sobe a pilha por fora do serviço possessio-stack"

echo "== desvio de arquivos sensíveis (.git, .env, dump, backup) para a jaula (apps.sh, S-0066, BK-TRAP13, ST-985)"
{ grep -q 'possessio_trap' "$T/envoy.yaml" || grep -q 'id_ed25519' "$T/envoy.yaml"; } && h_failed "base com desvio de arquivos sem pedir" || h_pass "sem POSSESSIO_EDGE_SECRET_FILES: nada de desvio na borda"
cp "$T/apps.env" "$T/sec.env"; echo 'POSSESSIO_EDGE_SECRET_FILES=jail' >>"$T/sec.env"
H_OUT=$(sh "$C/apps.sh" render "$T/sec.env" "$T/gate-sec.json" "$T/envoy-sec.yaml" 2>&1); H_RC=$?; h_expect "arquivos sensíveis jail: gera a borda" 0 ""
awk '/- name: dvwa$/ { v = 1 } v && /safe_regex/ && /git/ { re = 1 } v && /route: \{ cluster: possessio_trap/ { r = 1 } v && /ExtAuthzPerRoute/ { a = 1 } v && /cluster: app_dvwa/ { exit } END { exit !(re && r && a) }' "$T/envoy-sec.yaml" \
  && h_pass "arquivo sensível vai à jaula antes da aplicação, sem WAF nem gate (ST-985)" || h_failed "desvio de arquivos" "$(grep -n 'safe_regex\|possessio_trap' "$T/envoy-sec.yaml" | head)"
[ "$(grep -c 'route: { cluster: possessio_trap' "$T/envoy-sec.yaml")" -ge 2 ] && grep -q '^    - name: possessio_trap$' "$T/envoy-sec.yaml" \
  && h_pass "o desvio existe em cada aplicação e o cluster da jaula entra uma vez, mesmo sem subdomínio isca" || h_failed "cluster da jaula com arquivos sensíveis"
grep -q '^    static_layer: { re2.max_program_size.error_level: 1000 }$' "$T/envoy-sec.yaml" && h_pass "a borda aceita o tamanho da expressão dos arquivos sensíveis (BK-TRAP26, ST-1189)" \
  || h_failed "limite de RE2: o Envoy recusa a expressão e a borda não sobe"
"$H_ROOT/deploy/hardening/check-edge-tls.sh" - <"$T/envoy-sec.yaml" >/dev/null 2>&1 && h_pass "borda com desvio de arquivos passa no check-edge-tls" || h_failed "check-edge-tls com arquivos sensíveis"
cp "$T/apps.env" "$T/sec-nf.env"; echo 'POSSESSIO_EDGE_SECRET_FILES=notfound' >>"$T/sec-nf.env"
H_OUT=$(sh "$C/apps.sh" render "$T/sec-nf.env" "$T/gate-nf.json" "$T/envoy-nf.yaml" 2>&1); H_RC=$?; h_expect "arquivos sensíveis notfound: gera a borda" 0 ""
awk '/- name: dvwa$/ { v = 1 } v && /safe_regex/ && /git/ { re = 1 } v && re && /direct_response: \{ status: 404/ { ok = 1 } v && /cluster: app_dvwa/ { exit } END { exit !ok }' "$T/envoy-nf.yaml" \
  && ! grep -q 'possessio_trap' "$T/envoy-nf.yaml" && h_pass "notfound: a borda devolve 404 e não acende a jaula" || h_failed "arquivos sensíveis notfound"
cp "$T/apps.env" "$T/sec-bad.env"; echo 'POSSESSIO_EDGE_SECRET_FILES=sim' >>"$T/sec-bad.env"
H_OUT=$(sh "$C/apps.sh" check "$T/sec-bad.env" 2>&1); H_RC=$?; h_expect "valor inválido de arquivos sensíveis é recusado" 2 "off, jail ou notfound"

echo "== IP real do cliente na borda (apps.sh, BK-BAN14, S-0052)"
grep -q 'filter_chain_match: {}  # possessio:clientip-match' "$T/envoy.yaml" && grep -q 'xff_num_trusted_hops: 0  # possessio:clientip-hops' "$T/envoy.yaml" \
  && h_pass "sem proxy: a borda aceita qualquer origem e usa o par da conexão" || h_failed "clientes diretos" "$(grep clientip "$T/envoy.yaml")"
cp "$T/apps.env" "$T/cf.env"; echo 'POSSESSIO_EDGE_CLIENT_IP=cloudflare' >>"$T/cf.env"
H_OUT=$(sh "$C/apps.sh" render "$T/cf.env" "$T/gate.json" "$T/envoy-cf.yaml" 2>&1); H_RC=$?; h_expect "cloudflare: gera a borda" 0 ""
grep -q 'address_prefix: "173.245.48.0", prefix_len: 20' "$T/envoy-cf.yaml" && grep -q 'header_name: cf-connecting-ip' "$T/envoy-cf.yaml" \
  && grep -q 'use_remote_address: false  # possessio:clientip-remote' "$T/envoy-cf.yaml" && ! grep -q 'xff_num_trusted_hops' "$T/envoy-cf.yaml" \
  && ! grep -q 'address_prefix: "2400:cb00::"' "$T/envoy-cf.yaml" \
  && h_pass "cloudflare: só as faixas IPv4 da Cloudflare abrem conexão; cliente do CF-Connecting-IP" || h_failed "borda com cloudflare" "$(grep clientip "$T/envoy-cf.yaml" | cut -c1-200)"
# CF-Connecting-IP só vale porque ninguém fora da Cloudflare conecta: uma única cadeia, casada pelo par TCP de
# verdade (direct_source_prefix_ranges, não source_prefix_ranges, que o PROXY protocol reescreve), e nenhuma cadeia
# padrão. Uma conexão direta de outro endereço com CF-Connecting-IP forjado não acha cadeia e é fechada.
[ "$(grep -c 'filter_chain_match:' "$T/envoy-cf.yaml")" = 1 ] && grep -q 'filter_chain_match: { direct_source_prefix_ranges: \[' "$T/envoy-cf.yaml" \
  && ! grep -q 'default_filter_chain' "$T/envoy-cf.yaml" && ! grep -qE '(^|[^_])source_prefix_ranges' "$T/envoy-cf.yaml" \
  && h_pass "cloudflare: conexão direta de fora das faixas não acha cadeia (CF-Connecting-IP forjado não entra)" \
  || h_failed "cloudflare: borda aceita conexão de fora das faixas" "$(grep -nE 'filter_chain|source_prefix' "$T/envoy-cf.yaml" | cut -c1-160)"
"$H_ROOT/deploy/hardening/check-edge-tls.sh" - <"$T/envoy-cf.yaml" >/dev/null 2>&1 && h_pass "borda com cloudflare passa no check-edge-tls" || h_failed "check-edge-tls com cloudflare"
cp "$T/apps.env" "$T/px.env"; printf 'POSSESSIO_EDGE_CLIENT_IP=proxies\nPOSSESSIO_EDGE_PROXY_CIDRS=10.20.0.0/16,192.0.2.0/24\nPOSSESSIO_EDGE_PROXY_HOPS=2\n' >>"$T/px.env"
H_OUT=$(sh "$C/apps.sh" render "$T/px.env" "$T/gate.json" "$T/envoy-px.yaml" 2>&1); H_RC=$?; h_expect "proxies: gera a borda" 0 ""
grep -q '{ address_prefix: "10.20.0.0", prefix_len: 16 }, { address_prefix: "192.0.2.0", prefix_len: 24 }' "$T/envoy-px.yaml" && grep -q 'xff_num_trusted_hops: 2 ' "$T/envoy-px.yaml" \
  && h_pass "proxies: faixas e saltos do arquivo" || h_failed "borda com proxies" "$(grep clientip "$T/envoy-px.yaml")"
# BK-BAN42: nos três modos a borda apaga o x-request-id recebido antes de gerar o dela.
for x in envoy envoy-cf envoy-px; do
  [ "$(grep -c -- '- remove: x-request-id$' "$T/$x.yaml")" = 1 ] && grep -q 'generate_request_id: true$' "$T/$x.yaml" \
    && h_pass "$x: o id do pedido é sempre o da borda" || h_failed "$x: a borda aceita o x-request-id do cliente"
done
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
  # Instalação de antes da separação: o público estava em envoy.crt; a borda nova o lê de edge.crt e o envoy.crt volta
  # a ser o da CA interna.
  mkdir -p "$P/pki/envoy" "$P/ca/envoy"; rm -f "$P/pki/envoy/edge.crt" "$P/pki/envoy/edge.key"
  echo publico >"$P/pki/envoy/envoy.crt"; echo chave-publica >"$P/pki/envoy/envoy.key"
  echo interno >"$P/ca/envoy/envoy.crt"; echo chave-interna >"$P/ca/envoy/envoy.key"
  cp "$T/envoy-cf.yaml" "$P/envoy.yaml"
  H_OUT=$(POSSESSIO_CONFIG_DIR=$P POSSESSIO_EDGE_RESTART=true sh "$C/apps.sh" refresh "$T/cf.env" 2>&1); H_RC=$?; h_expect "refresh separa o certificado público" 0 "separado em"
  [ "$(cat "$P/pki/envoy/edge.crt")" = publico ] && [ "$(cat "$P/pki/envoy/envoy.crt")" = interno ] \
    && h_pass "público em edge.crt, envoy.crt de volta à CA interna" || h_failed "separação do certificado público"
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
# Simulador de operador: restart_jails perguntava o status de jails desligadas e o fail2ban registrava
# UnknownJailException a cada apply. Agora lê a lista de ativas uma vez e só toca nas que estão nela.
mkdir -p "$T/f2b" && ln -sf "$C/test/stub" "$T/f2b/fail2ban-client"
eval "$(awk '/^active_jails\(\) \{/,/^\}/' "$C/ban.sh")"; eval "$(awk '/^restart_jails\(\) \{/,/^\}/' "$C/ban.sh")"
: >"$T/f2b.log"
(PATH="$T/f2b:$PATH" STUB_LOG="$T/f2b.log" STUB_F2B_JAILS="sshd,possessio-edge,recidive" restart_jails possessio-edge possessio-modsecurity possessio-trap)
if grep -qx 'fail2ban-client reload --restart possessio-edge' "$T/f2b.log" && ! grep -Eq 'possessio-(modsecurity|trap)' "$T/f2b.log" \
  && [ "$(grep -cx 'fail2ban-client status' "$T/f2b.log")" = 1 ]; then
  h_pass "restart_jails lê as ativas uma vez e não pergunta por jail desligada"
else
  h_failed "restart_jails pergunta ou reinicia jail desligada" "$(cat "$T/f2b.log")"
fi
grep -q 'fail2ban-client status "$j"' "$C/ban.sh" && h_failed "ban.sh ainda pergunta o status jail a jail" || h_pass "ban.sh sem status jail a jail"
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

echo "== achados do ensaio numa VM amd64 limpa"
# Pacote: todo arquivo que os scripts do instalador leem do pacote está no pacote. Antes faltavam capacity.conf
# (a etapa 1 recusava o host) e software-kms-risk.txt (o aceite do KMS virtual não tinha texto).
if git -C "$H_ROOT" rev-parse --verify HEAD >/dev/null 2>&1; then
  printf 'POSSESSIO_VERSION=0.0.0-test\n' >"$T/release.env"
  # O pacote sai de um commit (git archive). stash create faz um commit solto com o índice e a árvore de trabalho, sem
  # tocar na pilha do stash nem em ref nenhuma, para o teste ver a mudança antes do commit; sem mudança, HEAD.
  bc=$(git -C "$H_ROOT" stash create 2>/dev/null); bc=${bc:-HEAD}
  if (cd "$H_ROOT" && bash deploy/container/bundle.sh --release-env "$T/release.env" --commit "$bc" --out "$T/dist" >/dev/null 2>&1); then
    tar -tzf "$T/dist/possessio-stack-0.0.0-test.tar.gz" | sed 's|^possessio-stack-0.0.0-test/||' >"$T/bundle.list"
    tar -tvzf "$T/dist/possessio-stack-0.0.0-test.tar.gz" >"$T/bundle.long"
    miss=""
    for f in $(cd "$C" && grep -ohE '\$(HARD|HERE)/[A-Za-z0-9_./-]+' install.sh wizard.sh apps.sh host-prepare.sh enroll.sh update.sh 2>/dev/null | sort -u); do
      case "$f" in */) continue ;; esac
      p=${f#\$HARD/}; [ "$p" = "$f" ] && p="deploy/container/${f#\$HERE/}" || p="deploy/hardening/$p"
      case "$p" in *'$'*|deploy/container/../..*) continue ;; esac
      git -C "$H_ROOT" cat-file -e "$bc:$p" 2>/dev/null || continue  # gerado na instalação, não versionado
      grep -qx "$p" "$T/bundle.list" || grep -q "^$p/" "$T/bundle.list" || miss="$miss $p"
    done
    [ -z "$miss" ] && h_pass "pacote traz todo arquivo que o instalador lê" || h_failed "arquivos lidos pelo instalador fora do pacote:$miss"
    # start.sh lê do pacote por $bundle/...: o SQL do cadastro ficava de fora e o banco nascia vazio (BK-CD74).
    miss="" n=0
    for p in $(grep -ohE '\$bundle/deploy/[A-Za-z0-9_./-]+' "$H_ROOT/deploy/hardening/compose/start.sh" | sed 's|^\$bundle/||' | sort -u); do
      n=$((n + 1)); grep -qx "$p" "$T/bundle.list" || miss="$miss $p"
    done
    [ "$n" -ge 3 ] && [ -z "$miss" ] && grep -qx deploy/sql/gate-read-side.sql "$T/bundle.list" && h_pass "pacote traz o que o start.sh lê, com o SQL do cadastro" || h_failed "start.sh lê fora do pacote:$miss ($n)"
    # Simulador de operador: as unidades do install.sh rodavam /opt/possessio/current/deploy/container/waf-promote.sh e
    # support-spool.sh, e a console e o guia mandam rodar advisor.sh, que não estavam no pacote; apps.sh estava no
    # pacote sem o bit de execução. Todo caminho /opt/possessio/current/deploy/... citado nos scripts e na console
    # está no pacote, e todo .sh entre eles é executável no tar.
    miss="" noexec="" n=0
    for p in $(cd "$H_ROOT" && grep -ohE '/opt/possessio/current/deploy/[A-Za-z0-9_./-]+' deploy/container/*.sh \
        deploy/hardening/compose/start.sh go/console/*.go go/console/static/*.js 2>/dev/null | sed 's/[.]*$//' | sort -u); do
      p=${p#/opt/possessio/current/}; p=${p%/}; n=$((n + 1))
      grep -qx "$p" "$T/bundle.list" || grep -q "^$p/" "$T/bundle.list" || { miss="$miss $p"; continue; }
      case "$p" in
        *.sh) awk -v f="possessio-stack-0.0.0-test/$p" '$NF == f && substr($1, 4, 1) == "x" { ok = 1 } END { exit !ok }' "$T/bundle.long" \
          || noexec="$noexec $p" ;;
      esac
    done
    [ "$n" -ge 5 ] || h_failed "nenhum caminho /opt/possessio/current/deploy/... achado (teste sem alvo)"
    [ -z "$miss" ] && h_pass "pacote traz todo /opt/possessio/current/deploy/... citado ($n)" || h_failed "citados e fora do pacote:$miss"
    [ -z "$noexec" ] && h_pass "todo script citado é executável no pacote" || h_failed "citados sem bit de execução no pacote:$noexec"
  else
    h_failed "bundle.sh gera o pacote de teste"
  fi
fi
# Espera do apt: só o unattended-upgrade de verdade segura a trava; o -shutdown fica de pé o tempo todo no Ubuntu.
re=$(sed -n "s/^UU_RE='\(.*\)'$/\1/p" "$C/host-prepare.sh")
if [ -n "$re" ] && grep -q 'pgrep -f "$UU_RE"' "$C/host-prepare.sh" && ! grep -q 'pgrep -f unattended-upgrade ' "$C/host-prepare.sh"; then
  printf '%s\n' '/usr/bin/python3 /usr/bin/unattended-upgrade' '/usr/bin/python3 /usr/bin/unattended-upgrade --download-only' | grep -Evq "$re" \
    && h_failed "espera do apt não reconhece o unattended-upgrade" \
    || { printf '%s\n' '/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal' | grep -Eq "$re" \
      && h_failed "espera do apt casa com o unattended-upgrade-shutdown" || h_pass "espera do apt: casa o unattended-upgrade, não o -shutdown"; }
else
  h_failed "espera do apt casa por nome solto (unattended-upgrade-shutdown segura a instalação 10 minutos)"
fi
# Certificado público da borda em arquivo próprio: o autoassinado (ou o do cliente) sobrescrevia envoy.crt, que é o
# certificado do Envoy no mTLS interno, e o WAF recusava o Envoy (unknown CA): todo pedido virava 500.
lc=$(awk '/DownstreamTlsContext/ { d = 1 } d && /certificate_chain/ { print; exit }' "$T/envoy.yaml")
uc=$(awk '/- name: possessio_(waf|gate)$/ { c = 1 } c && /certificate_chain/ { print; c = 0 }' "$T/envoy.yaml")
case "$lc" in *'/etc/possessio/tls/edge.crt'*) h_pass "borda pública apresenta edge.crt" ;; *) h_failed "borda pública com o certificado do mTLS interno" "$lc" ;; esac
[ "$(printf '%s\n' "$uc" | grep -c '/etc/possessio/tls/envoy.crt')" = 2 ] && h_pass "WAF e gate recebem o envoy.crt da CA interna" || h_failed "clusters internos" "$uc"
grep -Eq 'PKI/envoy/envoy\.(crt|key)"? *$|-(keyout|out) "\$PKI/envoy/envoy\.' "$C/wizard.sh" && h_failed "assistente grava o certificado público em envoy.crt" || h_pass "assistente não toca no envoy.crt do mTLS interno"
grep -q '"$PKI/envoy/edge.crt"' "$C/wizard.sh" && grep -q '"$PKI/envoy/edge.key"' "$C/wizard.sh" && h_pass "assistente grava o público em edge.crt/edge.key" || h_failed "assistente sem edge.crt"
# apps.sh apply no próprio /etc/possessio/apps.env (editar e aplicar): install recusava "are the same file" e o apply
# parava. O apply instala da cópia que leu. (O apply exige root; aqui vale a forma, o caminho real é o do lab.)
ap=$(awk '/^  apply\)/,/;;$/' "$C/apps.sh")
if printf '%s\n' "$ap" | grep -q 'cp "$file" "$tmp/apps.env"' && printf '%s\n' "$ap" | grep -q 'install -m 0644 "$tmp/$f" "$CONF/$f"' \
  && ! printf '%s\n' "$ap" | grep -q 'install -m 0644 "$file"'; then
  h_pass "apply instala o apps.env da cópia lida (aplicar no próprio apps.env funciona)"
else
  h_failed "apply instala direto do arquivo de entrada (mesmo arquivo recusado)"
fi
# Console da instalação padrão: a tela WAF dizia "Start the console with -waf-log". O log do WAF chega à console pelo
# journal (BK-CO22): o WAF grava só na saída padrão, o Docker leva ao journal com a etiqueta possessio-waf e uma
# unidade do host copia para /srv/possessio/waf-log/waf.log, que a console lê só leitura. O WAF não toca arquivo
# nenhum: com `a` no perfil, o AppArmor negava cada write() (ensaio amd64). Estes testes não dependem
# de AppArmor; o AppArmor de verdade só se prova na VM. E todo caminho que a console recebe por flag precisa estar
# montado no contêiner dela.
CP="$H_ROOT/deploy/hardening/compose/compose.production.yaml"
svcf() { awk -v s="  $2:" '$0 == s { on = 1; next } on && /^  [a-z][a-z0-9-]*:$/ { exit } on && /^[a-z]/ { exit } on' "$1"; }
svc() { svcf "$CP" "$1"; }
con=$(svc console); wf=$(svc waf)
# Camada de runtime do L7 (BK-L7-22): o gate escreve e troca o grupo para 1729, então precisa do grupo como o Envoy,
# que lê. Sem o group_add no gate, a postura inicial não nascia e a borda respondia 429 a todos (simulador de operador).
for s in gate envoy; do
  svc "$s" | grep -qF 'group_add: ["1729"]' && h_pass "$s com group_add 1729 (camada de runtime do L7)" || h_failed "$s sem group_add 1729: a camada de runtime do L7 não é escrita ou lida"
done
printf '%s\n' "$con" | grep -q '"-waf-log", "/var/log/possessio-waf/waf.log"' && h_pass "console recebe -waf-log" || h_failed "console sem -waf-log"
printf '%s\n' "$con" | grep -q 'waf-log:/var/log/possessio-waf:ro$' && h_pass "console monta o log do WAF só leitura" || h_failed "console sem o log do WAF montado (ro)"
printf '%s\n' "$wf" | grep -q 'logging: { driver: journald, options: { tag: possessio-waf } }' \
  && h_pass "WAF no journal com a etiqueta possessio-waf" || h_failed "WAF sem o driver journald (tag possessio-waf)"
printf '%s\n' "$wf" | grep -v '^ *#' | grep -q -- '-log-file\|waf-log' && h_failed "WAF ainda grava ou monta o log em arquivo" || h_pass "WAF sem arquivo de log nem montagem"
grep -q 'waf.log\|/var/log' "$H_ROOT/deploy/hardening/apparmor/possessio-waf" \
  && h_failed "perfil do WAF ainda concede arquivo de log" || h_pass "perfil do WAF sem arquivo de log"
grep -q 'possessio-waf.*waf.log' "$H_ROOT/deploy/hardening/check-edge-sandbox.sh" \
  && h_failed "check-edge-sandbox ainda aceita o log do WAF" || h_pass "check-edge-sandbox sem exceção para o log do WAF"
# Todo compose que troca o command da console repete todas as flags da produção (o compose.enroll.yaml perdia o
# -waf-log): a console subia com a matrícula e sem o log do WAF.
flags() { printf '%s\n' "$1" | sed -n 's/^ *command: \[\(.*\)\]$/\1/p' | tr ',' '\n' | tr -d ' "' | grep '^-' | sort -u; }
base=$(flags "$con") over=0
for f in "$H_ROOT"/deploy/hardening/compose/compose.*.yaml; do
  [ "$f" = "$CP" ] && continue
  c=$(svcf "$f" console | grep '^ *command:') || continue
  over=$((over + 1))
  lack=$(printf '%s\n' "$base" | while read -r fl; do flags "$c" | grep -qx -- "$fl" || printf ' %s' "$fl"; done)
  [ -z "$lack" ] && h_pass "$(basename "$f"): command da console com todas as flags da produção" || h_failed "$(basename "$f"): console sem$lack"
done
[ "$over" -ge 1 ] && h_pass "compose que sobrescrevem a console conferidos ($over)" || h_failed "nenhum compose sobrescreve a console (teste sem alvo)"
miss=""
for p in $(printf '%s\n' "$con" | sed -n 's/^ *command: \[\(.*\)\]$/\1/p' | tr ',' '\n' | tr -d ' "' | grep '^/'); do
  ok=0
  for m in $(printf '%s\n' "$con" | sed -n 's/^ *- \${[^}]*}[^:]*:\([^:]*\)\(:ro\)\{0,1\}$/\1/p'); do
    case "$p" in "$m"|"$m"/*) ok=1 ;; esac
  done
  # segredo do Compose: vale o que o serviço declara
  for m in $(printf '%s\n' "$con" | sed -n 's/^ *secrets: \[\(.*\)\]$/\1/p' | tr ',' ' '); do [ "$p" = "/run/secrets/$m" ] && ok=1; done
  [ "$ok" = 1 ] || miss="$miss $p"
done
# Tela de limites de tráfego: a console lê a configuração da borda, a mesma do Envoy, só leitura.
printf '%s\n' "$con" | grep -q '"-edge-config", "/etc/possessio/envoy.yaml"' && h_pass "console recebe -edge-config" || h_failed "console sem -edge-config"
printf '%s\n' "$con" | grep -qF '${POSSESSIO_ENVOY_CONFIG:-../mtls/envoy-production.yaml}:/etc/possessio/envoy.yaml:ro' \
  && h_pass "console monta a configuração da borda só leitura" || h_failed "console sem a configuração da borda montada (ro)"
[ -z "$miss" ] && h_pass "todo caminho das flags da console está montado" || h_failed "caminhos da console sem montagem:$miss"
grep -q '/srv/possessio/waf-log' "$C/install.sh" && grep -q 'waf-log/waf.log' "$C/install.sh" \
  && h_pass "instalador cria o diretório e o arquivo do log do WAF" || h_failed "instalador não cria o log do WAF"
# Recusas da borda pelo journal (S-0052, BK-BAN12): o Envoy abre access log em arquivo com O_CREAT e o perfil só de
# acréscimo nunca concede criar, então o refused.log era negado. As recusas vão para a saída padrão do Envoy, o
# driver journald do Docker as grava com a etiqueta possessio-edge e o fail2ban lê o journal.
env_=$(svc envoy)
printf '%s\n' "$env_" | grep -q 'logging: { driver: journald, options: { tag: possessio-edge } }' \
  && h_pass "Envoy no journal com a etiqueta possessio-edge" || h_failed "Envoy sem o driver journald (tag possessio-edge)"
printf '%s\n' "$env_" | grep -q '/var/log/possessio' && h_failed "Envoy ainda monta diretório de log" || h_pass "Envoy sem diretório de log gravável"
EP="$H_ROOT/deploy/hardening/mtls/envoy-production.yaml"
grep -q 'FileAccessLog\|access_loggers.file' "$EP" && h_failed "borda ainda grava access log em arquivo" || h_pass "borda sem access log em arquivo"
# O assistente rodado de novo não rebaixa um WAF já promovido (BK-WAF35: só um humano rebaixa).
grep -q '\[ -f /etc/possessio/possessio-waf.json \] || printf .{"mode":"monitor"}' "$C/wizard.sh" \
  && h_pass "assistente só cria o arquivo de modo do WAF, nunca o reescreve" || h_failed "assistente reescreve o modo do WAF para monitor"
# Prontidão do WAF (BK-WAF31): o terceiro logger é a linha JSON de todo pedido, que o possessio-waf evaluate junta ao
# log do WAF; antes só havia 403/413 e a avaliação ficava em too_early para sempre (go/waf envoy_test.go confere os campos).
# O quarto é a linha "trap" do subdomínio isca (S-0066), que a jail possessio-trap lê no journal como as recusas.
[ "$(grep -c 'access_loggers.stream.v3.StdoutAccessLog' "$EP")" = 4 ] && ! grep -q 'FileAccessLog' "$EP" \
  && h_pass "recusas, prova de origem, prontidão e isca na saída padrão, nenhum em arquivo" || h_failed "loggers da borda fora da saída padrão"
grep -q 'refused.log' "$C/install.sh" "$H_ROOT/deploy/hardening/apparmor/possessio-envoy" "$C/cloudflare.sh" \
  && h_failed "instalador, perfil do Envoy ou cloudflare.sh ainda falam do refused.log" || h_pass "nenhum refused.log no instalador, no perfil e no cloudflare.sh"
grep -q 'journalctl CONTAINER_TAG=possessio-edge' "$C/cloudflare.sh" && h_pass "cloudflare.sh aponta o journal para as linhas unproven" || h_failed "cloudflare.sh sem o journalctl"
# IP real do cliente pelo assistente (BK-BAN14): no ensaio a borda atrás da Cloudflare precisou de
# apps.env editado e apps.sh apply depois da instalação. O assistente pergunta (direct, cloudflare, proxies), guarda
# nas respostas e grava no apps.env que gera.
grep -q 'ui_choose POSSESSIO_EDGE_CLIENT_IP ' "$C/wizard.sh" && grep -q '"direct:' "$C/wizard.sh" && grep -q '"cloudflare:' "$C/wizard.sh" && grep -q '"proxies:' "$C/wizard.sh" \
  && h_pass "assistente pergunta o IP do cliente (direct, cloudflare, proxies)" || h_failed "assistente não pergunta o IP do cliente"
sed -n "s/^ANS_KEYS='\(.*\)'$/\1/p" "$C/wizard.sh" >"$T/ansre"
for k in POSSESSIO_EDGE_CLIENT_IP POSSESSIO_EDGE_PROXY_CIDRS POSSESSIO_EDGE_PROXY_HOPS; do
  printf '%s\n' "$k" | grep -Eqx "$(cat "$T/ansre")" && h_pass "resposta $k aceita no arquivo de respostas" || h_failed "resposta $k fora do ANS_KEYS"
done
# o bloco que gera o apps.env, rodado com as respostas
awk '/^\{$/ { on = 1 } on { print } /^\} >\/etc\/possessio\/apps.env$/ { exit }' "$C/wizard.sh" | sed 's|^} >/etc/possessio/apps.env$|}|' >"$T/appsblk.sh"
gen() { env POSSESSIO_APPS=1 POSSESSIO_APP_1_NAME=a POSSESSIO_APP_1_HOST=a.example.com POSSESSIO_APP_1_UPSTREAM=http://10.0.0.1:80 POSSESSIO_APP_1_PREFIX=/ \
  POSSESSIO_MODE_OWNER=o@example.com now=x exp=y "$@" sh "$T/appsblk.sh"; }
gen POSSESSIO_EDGE_CLIENT_IP=cloudflare | grep -qx 'POSSESSIO_EDGE_CLIENT_IP=cloudflare' && h_pass "apps.env gerado com POSSESSIO_EDGE_CLIENT_IP=cloudflare" || h_failed "apps.env sem o IP do cliente" "$(gen POSSESSIO_EDGE_CLIENT_IP=cloudflare)"
o=$(gen POSSESSIO_EDGE_CLIENT_IP=proxies POSSESSIO_EDGE_PROXY_CIDRS=198.51.100.0/24 POSSESSIO_EDGE_PROXY_HOPS=2)
printf '%s\n' "$o" | grep -qx 'POSSESSIO_EDGE_PROXY_CIDRS=198.51.100.0/24' && printf '%s\n' "$o" | grep -qx 'POSSESSIO_EDGE_PROXY_HOPS=2' \
  && h_pass "apps.env gerado com faixas e saltos do proxy" || h_failed "apps.env sem faixas/saltos" "$o"
gen POSSESSIO_EDGE_CLIENT_IP=direct | grep -q 'POSSESSIO_EDGE_PROXY' && h_failed "direct grava faixas de proxy" || h_pass "direct não grava faixas de proxy"
# Rodar o assistente de novo mantém o apps.env que já existe (aplicações acrescentadas pela console, rotas já em
# enforce) e guarda uma cópia datada; só a primeira vez gera do zero.
awk '/^# Aplicações: o apps.env/,/^chmod 0644 \/etc\/possessio\/apps.env$/' "$C/wizard.sh" | sed "s|/etc/possessio|$T/re|g" >"$T/rerun.sh"
mkdir -p "$T/re"; printf 'POSSESSIO_APPS=3\nPOSSESSIO_APP_3_MODE=enforce\n' >"$T/re/apps.env"
( ui_info() { :; }; POSSESSIO_MODE_DAYS=14; POSSESSIO_APPS=1; . "$T/rerun.sh" ) >/dev/null 2>&1
grep -qx 'POSSESSIO_APP_3_MODE=enforce' "$T/re/apps.env" && h_pass "assistente de novo mantém o apps.env existente" || h_failed "assistente de novo reescreve o apps.env" "$(cat "$T/re/apps.env")"
bkm=$(for f in "$T/re"/apps.env.*; do stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f"; done | head -1)
[ "$bkm" = 600 ] && h_pass "cópia datada do apps.env só para root (0600)" || h_failed "cópia datada do apps.env com modo $bkm"
ls "$T/re"/apps.env.* >/dev/null 2>&1 && h_pass "assistente de novo guarda cópia datada do apps.env" || h_failed "assistente de novo sem cópia do apps.env"
# host.env: toda chave que o instalador, o assistente e o apps.sh gravam é lida pelo start.sh. No ensaio,
# cada subida avisava "chave ignorada em host.env: POSSESSIO_DECEIVE" e "...POSSESSIO_DECEIVE_LANGS".
re=$(sed -n "/^load_env \"\${POSSESSIO_HOST_ENV/{n;s/^ *'\\(.*\\)'\$/\\1/p;}" "$H_ROOT/deploy/hardening/compose/start.sh")
hk=$( { awk '/echo "# Gerado por deploy\/container\/install.sh \(S-0040\)/,/write 0644 \/etc\/possessio\/host.env/' "$C/install.sh"
        grep -E 'host.env|^kms_env=|^\[ "\$POSSESSIO_KMS" = cloud \]|^for kv in ' "$C/wizard.sh"
        awk '/^deceive_langs\(\)/,/^}/' "$C/apps.sh"; } | grep -oE '(POSSESSIO_[A-Z_]+|DOCKER_HOST)=' | tr -d '=' | sort -u)
lost=""
for k in $hk; do printf '%s\n' "$k" | grep -Eqx "$re" || lost="$lost $k"; done
[ -n "$re" ] && [ -n "$hk" ] && h_pass "start.sh tem a lista de chaves do host.env ($(printf '%s\n' "$hk" | wc -l | tr -d ' ') chaves gravadas)" || h_failed "não achei a lista do start.sh ou as chaves gravadas"
[ -z "$lost" ] && h_pass "start.sh aceita toda chave que a instalação grava no host.env" || h_failed "start.sh ignora chaves gravadas no host.env:$lost"
# Telemetria (BK-T83, BK-T84): ligada por padrão, na console e na pilha; rede própria, sem edge, core nem kms.
tl=$(svc telemetry)
printf '%s\n' "$con" | grep -qF '"-telemetry-url", "${POSSESSIO_TELEMETRY_URL-https://telemetry:9300}"' && h_pass "console recebe o endereço da telemetria" || h_failed "console sem -telemetry-url"
printf '%s\n' "$con" | grep -q 'networks: \[console, telemetry\]' && printf '%s\n' "$tl" | grep -q 'networks: \[telemetry, siem\]' \
  && grep -q '^  telemetry: { internal: true }' "$CP" && [ "$(grep -v '^ *#' "$CP" | grep -c 'networks: .*siem')" = 1 ] \
  && h_pass "API da telemetria só na rede interna com a console; saída do SIEM só dela" || h_failed "redes da telemetria"
printf '%s\n' "$tl" | grep '^ *- .*var/log' | grep -v ':ro$' | grep -q . && h_failed "telemetria com log gravável" || h_pass "telemetria lê os logs só leitura"
printf '%s\n' "$tl" | grep -q 'ports:' && h_failed "telemetria publica porta" || h_pass "telemetria não publica porta no host"
printf '%s\n' "$con" | grep -q 'depends_on: \[collector\]' && ! grep -v '^ *#' "$CP" | grep 'depends_on' | grep -q telemetry && h_pass "nada depende da telemetria para subir" || h_failed "serviço depende da telemetria"
grep -q 'telemetry-setup.sh" prepare' "$C/wizard.sh" && grep -q '^svcs=.*telemetry' "$C/wizard.sh" && h_pass "assistente prepara e sobe a telemetria" || h_failed "assistente sem telemetria"
# História do aparelho (BK-DH21, ST-1151): lê todos os logs, então não fala com ninguém; a console a lê só leitura.
hs=$(svc history)
printf '%s\n' "$hs" | grep -q 'network_mode: none' && ! printf '%s\n' "$hs" | grep -Eq 'ports:|networks:' && h_pass "história do aparelho sem rede" || h_failed "história com rede"
printf '%s\n' "$hs" | grep 'var/log' | grep -v ':ro$' | grep -v 'history-events:' | grep -q . && h_failed "história com log gravável" || h_pass "história lê os logs só leitura"
printf '%s\n' "$con" | grep -qF '"-history-dir", "${POSSESSIO_HISTORY_DIR-/var/lib/possessio-history}"' && printf '%s\n' "$con" | grep -q '/history:/var/lib/possessio-history:ro' && h_pass "console lê a trilha só leitura" || h_failed "console sem a trilha"
! grep -v '^ *#' "$CP" | grep 'depends_on' | grep -q history && grep -q '^svcs=.*history' "$C/wizard.sh" && h_pass "nada depende da história para subir, e o assistente a sobe" || h_failed "história no assistente"
grep -q 'possessio-history' "$C/images/go-service.Dockerfile" && h_pass "imagem da telemetria leva o possessio-history" || h_failed "imagem sem possessio-history"
# Política do navegador (S-0054, ST-1161, ST-1162): serviço só na rede da borda, política só leitura, e nada espera por ele.
cs=$(svc csp); ca=$(svc csp-auto)
printf '%s\n' "$cs" | grep -q 'networks: \[edge\]' && ! printf '%s\n' "$cs" | grep -q 'ports:' && printf '%s\n' "$cs" | grep -q 'csp-policy:/etc/possessio/csp:ro' && h_pass "CSP só na rede da borda e só lê a política" || h_failed "serviço csp"
printf '%s\n' "$ca" | grep -q 'network_mode: none' && printf '%s\n' "$ca" | grep -q 'POSSESSIO_CSP_POLICY_MODE:-ro' && printf '%s\n' "$ca" | grep -q 'PROPOSE:-true' && h_pass "csp-auto sem rede e, por padrão, só propõe" || h_failed "serviço csp-auto"
! grep -v '^ *#' "$CP" | grep 'depends_on' | grep -q csp && grep -q '^svcs=.* csp csp-auto' "$C/wizard.sh" && grep -q 'possessio-csp' "$C/images/go-service.Dockerfile" && h_pass "nada depende da CSP, o assistente a sobe e a imagem a leva" || h_failed "CSP no assistente"
mkdir -p "$T/cspc"; for k in off open closed; do
  cp "$T/envoy.yaml" "$T/cspc/envoy.yaml"
  if [ "$k" != off ]; then POSSESSIO_HOST_ROOT=1 POSSESSIO_CONFIG_DIR=$T/cspc sh "$C/apps.sh" csp-edge "$k" >/dev/null 2>&1; [ $? = 10 ] || h_failed "csp-edge $k"; fi
  [ "$(grep -c 'name: possessio[.]csp$' "$T/cspc/envoy.yaml")" = "$([ "$k" = off ] && echo 0 || echo 1)" ] && [ "$(grep -c 'path: "/__possessio/csp-report"' "$T/cspc/envoy.yaml")" = "$([ "$k" = off ] && echo 0 || grep -c 'possessio-l7:end early-routes' "$T/envoy.yaml")" ] && h_pass "borda $k: um filtro e um endereço de relatórios por host virtual" || h_failed "borda $k"
done
awk '/http_filters:/ { f = 1 } f && /^ *- name: / { print $3 }' "$T/cspc/envoy.yaml" | grep -A1 '^possessio[.]csp$' | tail -1 | grep -qx envoy.filters.http.ext_authz && h_pass "CSP logo antes do gate" || h_failed "ordem dos filtros"
# BK-OP64, ST-1222: na troca, só a instância da CSP que já passou no teste de saúde entra na conta (panic incluído).
awk '/possessio-csp:begin cluster/ { f = 1 } f { print } /possessio-csp:end cluster/ { f = 0 }' "$T/cspc/envoy.yaml" >"$T/cspc/cluster"
if grep -q 'common_lb_config: { ignore_new_hosts_until_first_hc: true }' "$T/cspc/cluster" && grep -q 'grpc_health_check: {}' "$T/cspc/cluster" \
  && grep -q 'slow_start_window: 20s' "$T/cspc/cluster"; then h_pass "CSP: o novo só recebe pedido depois do primeiro teste de saúde"; else h_failed "cluster da CSP na troca"; fi
# BK-CP73: cada aplicação no host virtual dela (um mapa typed_per_filter_config só, mesmo quando o host já tinha um)
ce() { POSSESSIO_HOST_ROOT=1 POSSESSIO_CONFIG_DIR=$T/cspc sh "$C/apps.sh" csp-edge "$@" >/dev/null 2>&1; }
cp "$T/envoy.yaml" "$T/cspc/envoy.yaml"; rm -f "$T/cspc/envoy-recreate.pending"
ce --check closed dvwa=open api=closed; [ $? = 10 ] && cmp -s "$T/cspc/envoy.yaml" "$T/envoy.yaml" && [ ! -e "$T/cspc/envoy-recreate.pending" ] && h_pass "--check diz que mudaria e não escreve" || h_failed "--check"
ce closed dvwa=open api=closed; [ $? = 10 ] && [ -e "$T/cspc/envoy-recreate.pending" ] && h_pass "borda trocada com a marca de recriação" || h_failed "csp-edge por aplicação"
vh=$(awk '/^ *- name: / { n = $3 } /^ *domains: / { v = n; d = match($0, /[^ ]/) } v != "" && /^ *typed_per_filter_config:/ && match($0, /[^ ]/) == d { c[v]++ }
  /possessio-csp:begin vhost/ { print $4, $5 } /failure_mode_allow: (true|false) }/ && v != "" { print v, $(NF - 1) } END { for (k in c) if (c[k] > 1) print "dup", k }' "$T/cspc/envoy.yaml" | sort | tr '\n' ' ')
[ "$vh" = "api closed api false dvwa open dvwa true " ] && h_pass "dvwa deixa passar, api recusa, sem chave repetida" || h_failed "modo por host virtual" "$vh"
ce closed dvwa=open api=closed; [ $? = 0 ] && h_pass "mesmo modo: sem mudança" || h_failed "csp-edge não idempotente"
ce closed 'api=closed;x'; [ $? = 1 ] && h_pass "aplicação fora do formato recusada" || h_failed "formato da aplicação"
grep -q 'csp_edge "$m" "$1" "$(csp_apps "$CONF/envoy.yaml")"' "$C/apps.sh" && h_pass "apply e refresh mantêm o modo de cada aplicação" || h_failed "keep_csp perde o modo por aplicação"
POSSESSIO_HOST_ROOT=1 POSSESSIO_CONFIG_DIR=$T/cspc sh "$C/apps.sh" csp-edge off >/dev/null 2>&1; cmp -s "$T/cspc/envoy.yaml" "$T/envoy.yaml" && h_pass "tirar o filtro devolve a borda byte a byte" || h_failed "borda não voltou"
grep -c 'keep_csp "$tmp/envoy.yaml"' "$C/apps.sh" | grep -qx 2 && h_pass "apply e refresh mantêm o filtro como está" || h_failed "apply ou refresh perde o filtro"
# Guarda de saída (S-0038, BK-CD84, ST-1273): opcional, só na rede da borda, só no host virtual das aplicações dela.
eg=$(svc egress)
printf '%s\n' "$eg" | grep -q 'networks: \[edge\]' && ! printf '%s\n' "$eg" | grep -q 'ports:' && printf '%s\n' "$eg" | grep -q '/egress:/etc/possessio/egress:ro' && printf '%s\n' "$eg" | grep -q 'EGRESS_REPLICAS:-0' && h_pass "guarda de saída só na rede da borda, zero réplicas por padrão, configuração só leitura" || h_failed "serviço egress"
printf '%s\n' "$tl" | grep -q 'egress-log:/var/log/possessio-egress:ro' && printf '%s\n' "$tl" | grep -q '"-egress-log", "/var/log/possessio-egress/egress.jsonl"' && h_pass "telemetria lê os achados, só leitura (BK-T88)" || h_failed "telemetria sem os achados"
printf '%s\n' "$eg" | grep -q '"-state-key", "/etc/possessio/egress/state.key"' && [ "$(grep -v '^ *#' "$CP" | grep -c 'egress-state')" = 1 ] && h_pass "só a guarda de saída monta os logins (ST-1277)" || h_failed "egress-state montada fora da guarda"
printf '%s\n' "$con" | grep -q 'egress-log:/var/log/possessio-egress:ro' && ! printf '%s\n' "$con" | grep -q 'CONFIG_DIR:-/etc/possessio}/egress' && h_pass "console vê os achados e nunca os registros-isca" || h_failed "console e a guarda de saída"
! grep -v '^ *#' "$CP" | grep 'depends_on' | grep -q egress && grep -q 'possessio-egress' "$C/images/go-service.Dockerfile" && grep -q 'deploy/container/egress.sh' "$C/bundle.sh" && h_pass "nada depende dela, e a imagem e o pacote a levam" || h_failed "guarda de saída no pacote"
ee() { POSSESSIO_HOST_ROOT=1 POSSESSIO_CONFIG_DIR=$T/cspc sh "$C/apps.sh" "$@" >/dev/null 2>&1; }
cp "$T/envoy.yaml" "$T/cspc/envoy.yaml"
ee egress-edge; [ $? = 0 ] && cmp -s "$T/cspc/envoy.yaml" "$T/envoy.yaml" && h_pass "sem aplicação e sem filtro: nada a fazer" || h_failed "egress-edge vazio"
ee egress-edge --check api=open; [ $? = 10 ] && cmp -s "$T/cspc/envoy.yaml" "$T/envoy.yaml" && h_pass "egress-edge --check não escreve" || h_failed "egress-edge --check"
ee egress-edge api=closed; [ $? = 10 ] || h_failed "egress-edge"; cp "$T/cspc/envoy.yaml" "$T/cspc/so-egress.yaml"
[ "$(grep -c 'possessio-egress:begin vhost' "$T/cspc/envoy.yaml")" = 1 ] && grep -q 'possessio-egress:begin vhost api closed' "$T/cspc/envoy.yaml" && grep -A1 'name: possessio.egress$' "$T/cspc/envoy.yaml" | grep -q 'disabled: true' && grep -A1 'name: possessio.egress_observe$' "$T/cspc/envoy.yaml" | grep -q 'disabled: true' && h_pass "só a aplicação pedida passa pelo filtro" || h_failed "alcance do filtro"
awk '/http_filters:/ { f = 1 } f && /^ *- name: / { print $3 }' "$T/cspc/envoy.yaml" | awk '$1 == "envoy.filters.http.ext_authz" { a = NR } $1 == "possessio.egress" { e = NR } $1 == "possessio.egress_observe" { o = NR } $1 == "envoy.filters.http.router" && !r { r = NR } END { exit !(a && a < e && e < r && a < o && o < r) }' && h_pass "guarda de saída depois do gate" || h_failed "ordem da guarda de saída"
ee egress-edge api=closed; [ $? = 0 ] && h_pass "egress-edge idempotente" || h_failed "egress-edge não idempotente"
# ST-1270, BK-QC15: só a observação passa sem o serviço; com uma relação em bloqueio, sem o serviço é 503.
fma() { sed -n "/possessio-egress:begin vhost api $1\$/,/possessio-egress:end vhost/p" "$T/cspc/envoy.yaml" | grep -o 'failure_mode_allow: [a-z]*'; }
[ "$(fma closed)" = "failure_mode_allow: false" ] && h_pass "em bloqueio, o host virtual falha fechado" || h_failed "bloqueio sem failure_mode_allow: false" "$(fma closed)"
ee egress-edge api=open; [ "$(fma open)" = "failure_mode_allow: true" ] && h_pass "em observação, o host virtual passa sem o serviço" || h_failed "observação sem failure_mode_allow: true" "$(fma open)"
# BK-QC18: a observação liga o filtro com observability_mode (o Envoy não espera o serviço); o bloqueio, o síncrono.
fkey() { sed -n "/possessio-egress:begin vhost api $1\$/,/possessio-egress:end vhost/p" "$T/cspc/envoy.yaml" | grep -o 'possessio\.egress[a-z_]*:'; }
fblk() { awk -v n="$1" '/^ *- name: / { f = ($3 == n) } f' "$T/cspc/envoy.yaml" | sed -n '/typed_config:/,/processing_mode:/p'; }
[ "$(fkey open)" = "possessio.egress_observe:" ] && fblk possessio.egress_observe | grep -qx ' *observability_mode: true' && fblk possessio.egress_observe | grep -qx ' *failure_mode_allow: true' && ! fblk possessio.egress_observe | grep -q 'message_timeout\|allow_mode_override' && fblk possessio.egress_observe | grep -q "initial_metadata: \[ { key: x-possessio-egress-mode, value: observe } \]" && h_pass "observação: filtro com observability_mode, sem espera, metadado observe" || h_failed "observação sem observability_mode" "$(fkey open)"
awk '/^ *- name: possessio.egress_observe$/ { f = 1 } f && /response_body_mode:/ { print $2; exit }' "$T/cspc/envoy.yaml" | grep -qx STREAMED && awk '/^ *- name: possessio.egress_observe$/ { f = 1 } f && /request_body_mode:/ { print $2; exit }' "$T/cspc/envoy.yaml" | grep -qx STREAMED && h_pass "observação manda pedido e resposta em STREAMED" || h_failed "modo de corpo da observação"
ee egress-edge api=closed; [ "$(fkey closed)" = "possessio.egress:" ] && ! fblk possessio.egress | grep -q 'observability_mode' && fblk possessio.egress | grep -qx ' *failure_mode_allow: false' && fblk possessio.egress | grep -qx ' *message_timeout: 0.5s' && fblk possessio.egress | grep -q "initial_metadata: \[ { key: x-possessio-egress-mode, value: enforce } \]" && [ "$(fma closed)" = "failure_mode_allow: false" ] && h_pass "bloqueio: filtro síncrono, sem observability_mode, falha fechado, metadado enforce" || h_failed "bloqueio com observability_mode ou aberto" "$(fkey closed)"
cp "$T/cspc/so-egress.yaml" "$T/cspc/envoy.yaml"
ee egress-edge naoexiste=open; [ $? = 1 ] && cmp -s "$T/cspc/envoy.yaml" "$T/cspc/so-egress.yaml" && h_pass "aplicação que a borda não tem: recusa e não escreve" || h_failed "aplicação inexistente"
ee egress-edge 'api=open;x'; [ $? = 1 ] && h_pass "egress-edge: formato recusado" || h_failed "formato"
# As duas juntas, em qualquer ordem, dão a mesma borda, e tirar uma não mexe na outra.
ee csp-edge closed dvwa=open api=closed; cp "$T/cspc/envoy.yaml" "$T/cspc/a.yaml"
cp "$T/envoy.yaml" "$T/cspc/envoy.yaml"; ee csp-edge closed dvwa=open api=closed; cp "$T/cspc/envoy.yaml" "$T/cspc/so-csp.yaml"; ee egress-edge api=closed
cmp -s "$T/cspc/envoy.yaml" "$T/cspc/a.yaml" && h_pass "CSP e guarda de saída convivem em qualquer ordem" || h_failed "ordem muda a borda" "$(diff "$T/cspc/envoy.yaml" "$T/cspc/a.yaml" | head -20)"
# BK-WS07: na rota de WebSocket a guarda de saída fica desligada (vence o host virtual), com aviso no check e no
# egress-edge; tirar a guarda devolve a borda byte a byte, e a rota normal da aplicação continua com ela.
mkdir -p "$T/wsg"; printf 'POSSESSIO_APP_2_WEBSOCKET=on\n' | cat "$T/apps.env" - >"$T/wsg/apps.env"
sh "$C/apps.sh" render "$T/wsg/apps.env" "$T/wsg/gate.json" "$T/wsg/base.yaml" >/dev/null 2>&1 && cp "$T/wsg/base.yaml" "$T/wsg/envoy.yaml"
wsg() { POSSESSIO_HOST_ROOT=1 POSSESSIO_CONFIG_DIR=$T/wsg sh "$C/apps.sh" "$@" 2>"$T/wsg/err" >/dev/null; }
wsr() { awk '/# possessio:websocket-route/ { f = 1 } f && /^ *- match: \{ prefix: "\/" \}$/ { exit } f' "$T/wsg/envoy.yaml"; }
wsg egress-edge api=closed; r=$?
if [ "$r" = 10 ] && [ "$(grep -c 'possessio-egress:begin wsroute' "$T/wsg/envoy.yaml")" = 1 ] && wsr | grep -q 'possessio-egress:begin wsroute api' \
  && wsr | grep -q 'possessio.egress: { "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute, disabled: true }' \
  && wsr | grep -q 'possessio.egress_observe: { "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute, disabled: true }' \
  && grep -q 'possessio-egress:begin vhost api closed' "$T/wsg/envoy.yaml" && grep -q 'AVISO, aplicação api: a guarda de saída fica desligada na rota de WebSocket' "$T/wsg/err"; then
  h_pass "guarda de saída desligada só na rota de WebSocket, com aviso (BK-WS07)"
else h_failed "guarda de saída na rota de WebSocket" "rc=$r $(wsr | grep -n egress)"; fi
wsg egress-edge api=closed; [ $? = 0 ] && [ "$(grep -c 'possessio-egress:begin wsroute' "$T/wsg/envoy.yaml")" = 1 ] && h_pass "egress-edge com WebSocket idempotente" || h_failed "egress-edge com WebSocket não idempotente"
wsg egress-edge; cmp -s "$T/wsg/envoy.yaml" "$T/wsg/base.yaml" && h_pass "tirar a guarda devolve a borda com WebSocket byte a byte" || h_failed "borda com WebSocket não voltou"
cp "$T/wsg/base.yaml" "$T/wsg/envoy.yaml"; wsg egress-edge dvwa=open; ! grep -q 'possessio-egress:begin wsroute' "$T/wsg/envoy.yaml" && h_pass "aplicação sem a guarda: a rota de WebSocket fica como está" || h_failed "rota de WebSocket mudou sem a guarda"
H_OUT=$(sh "$C/apps.sh" check "$T/wsg/apps.env" 2>&1); H_RC=$?; h_expect "check avisa da rota de WebSocket sem a guarda de saída" 0 "aplicação api: WebSocket ligado; com a guarda de saída"
dup=$(awk '/^ *- name: / { n = $3 } /^ *domains: / { v = n; d = match($0, /[^ ]/) } v != "" && /^ *typed_per_filter_config:/ && match($0, /[^ ]/) == d { c[v]++ } END { for (k in c) if (c[k] > 1) print k }' "$T/cspc/envoy.yaml")
[ -z "$dup" ] && h_pass "sem chave repetida no host virtual" || h_failed "chave repetida" "$dup"
"$H_ROOT/deploy/hardening/check-edge-tls.sh" "$T/cspc/envoy.yaml" >/dev/null 2>&1 && h_pass "borda com as duas passa no check-edge-tls" || h_failed "check-edge-tls com as duas"
ee egress-edge; cmp -s "$T/cspc/envoy.yaml" "$T/cspc/so-csp.yaml" && h_pass "tirar a guarda deixa a CSP byte a byte" || h_failed "tirar a guarda mexeu na CSP"
cp "$T/cspc/a.yaml" "$T/cspc/envoy.yaml"; ee csp-edge off; cmp -s "$T/cspc/envoy.yaml" "$T/cspc/so-egress.yaml" && h_pass "tirar a CSP deixa a guarda byte a byte" || h_failed "tirar a CSP mexeu na guarda"
grep -c 'keep_egress "$tmp/envoy.yaml"' "$C/apps.sh" | grep -qx 2 && h_pass "apply e refresh mantêm a guarda de saída" || h_failed "apply ou refresh perde a guarda"
# Suporte remoto (BK-RSUP19, ST-1154): a console tem o pacote assinado e a pasta do soquete, só leitura; a pilha não
# instala nem sobe a ponte, que é root. O update.sh só roda o instalador com --upgrade, que recusa sem ponte (BK-RSUP20).
printf '%s\n' "$con" | grep -q 'remote-support}:/opt/possessio/remote-support:ro' && printf '%s\n' "$con" | grep -q ':/run/possessio:ro' && h_pass "console com o pacote da ponte e o soquete só leitura" || h_failed "console sem o suporte remoto"
! grep -rn 'possessio-remote-support-install.sh' "$C"/*.sh "$H_ROOT/deploy/hardening/compose" | grep -v '/bundle.sh:' | grep -v '/update.sh:' | grep -q . \
  && [ "$(grep -c 'sh "$bi"' "$C/update.sh")" = 1 ] && grep -q 'sh "$bi" --upgrade ' "$C/update.sh" && h_pass "nenhum script da pilha instala a ponte" || h_failed "a pilha instala a ponte"
rs="$T/rs"; mkdir -p "$rs"; for f in possessio-remote-support-0.0.0-test.tar.gz possessio-remote-support-install.sh; do echo x >"$rs/$f"; echo '{}' >"$rs/$f.sigstore.json"; done
rsb() { (cd "$H_ROOT" && bash deploy/container/bundle.sh --release-env "$T/release.env" --out "$T/dist-rs" --remote-support "$rs" 2>&1); }
if git -C "$H_ROOT" rev-parse --verify HEAD >/dev/null 2>&1; then
  rsb >/dev/null; [ "$(tar -tzf "$T/dist-rs/possessio-stack-0.0.0-test.tar.gz" | grep -c '/remote-support/possessio-')" = 4 ] && h_pass "pacote do operador leva a ponte assinada" || h_failed "pacote sem a ponte"
  # A cópia instalada em /opt/possessio/<versão> (install.sh apply_bundle e update.sh) leva a ponte: o compose monta
  # ../../../remote-support da versão em vigor, e sem a pasta a tela só dizia no_package.
  rsx="$T/rsx"; mkdir -p "$rsx" && tar -xzf "$T/dist-rs/possessio-stack-0.0.0-test.tar.gz" -C "$rsx" --strip-components=1
  for s in install.sh update.sh; do
    l=$(grep -o 'for p in deploy/hardening [^;]*;' "$C/$s" | head -1 | sed 's/^for p in //; s/;$//')
    d="$T/inst-$s"; mkdir -p "$d"
    for p in $l; do [ -e "$rsx/$p" ] && mkdir -p "$d/$(dirname "$p")" && cp -R "$rsx/$p" "$d/$p"; done
    [ -f "$d/remote-support/possessio-remote-support-install.sh" ] && [ -f "$d/remote-support/possessio-remote-support-0.0.0-test.tar.gz.sigstore.json" ] \
      && h_pass "$s copia a ponte para a versão instalada" || h_failed "$s não copia remote-support" "$l"
  done
  rm "$rs/possessio-remote-support-install.sh.sigstore.json"; rsb | grep -q 'falta .*install.sh.sigstore.json' && h_pass "sem uma das assinaturas o pacote não sai" || h_failed "pacote sem assinatura da ponte"
fi
# Imagens: o compose de produção sobe console, coletor e telemetria, então o build.sh precisa construí-las.
for i in console collector telemetry enroll; do
  grep -q "^$i|deploy/container/images/go-service.Dockerfile|$i|POSSESSIO_$(printf '%s' "$i" | tr a-z A-Z)_IMAGE" "$C/build.sh" \
    && h_pass "build.sh constrói $i" || h_failed "build.sh sem $i"
done
# Matrícula de aparelhos (compose-enroll fase A, BK-CD75, BK-CD77, BK-CD79; ST-1178): imagem com o binário, assistente
# desligado por padrão, entradas do cliente conferidas antes de mexer no host e sem valor padrão, pacote com o SQL.
D="$H_ROOT/deploy/container/images/go-service.Dockerfile"
grep -q -- '-o /out/possessio-enroll ./cmd/possessio-enroll' "$D" && grep -q '^FROM ${BASE} AS enroll$' "$D" \
  && awk '/AS enroll$/{f=1} f && /^USER 65532:65532$/{u=1} f && /^ENTRYPOINT \["\/possessio-enroll"\]$/{e=1} f && /^$/{exit} END{exit !(u && e)}' "$D" \
  && h_pass "imagem do possessio-enroll: binário próprio, 65532" || h_failed "imagem do possessio-enroll"
grep -q 'ui_choose POSSESSIO_ENROLL_DEVICES "[^"]*" off ' "$C/wizard.sh" && h_pass "assistente: matrícula de aparelhos desligada por padrão" || h_failed "assistente liga a matrícula por padrão"
for k in DEVICES_HOST TOKEN_ISSUER TOKEN_AUDIENCE JWKS_URI APPATTEST_TEAM_ID STEP_UP_VALUES; do
  grep -Eq "ui_ask POSSESSIO_ENROLL_$k \"[^\"]*\" \"\" " "$C/wizard.sh" || h_failed "assistente com padrão em POSSESSIO_ENROLL_$k"
done
h_pass "assistente: IdP, Team ID e passo a mais sem valor padrão"
pre=$(awk '/^if \[ "\$UI_INTERACTIVE" != 1 \]; then$/{f=1} f; f && /^fi$/{exit}' "$C/wizard.sh")
printf '%s\n' "$pre" | grep -q 'ui_check_choice POSSESSIO_ENROLL_DEVICES off on' && printf '%s\n' "$pre" | grep -q 'devices.sh" check' \
  && h_pass "arquivo de respostas: matrícula conferida antes de mexer no host" || h_failed "arquivo de respostas sem conferência da matrícula" "$pre"
awk '/devices.sh" setup/{d=NR} /apps.sh" render/{r=NR} END{exit !(d && r && d < r)}' "$C/wizard.sh" && grep -q '^\[ "${POSSESSIO_ENROLL_DEVICES:-off}" = on \] && svcs="$svcs enroll"$' "$C/wizard.sh" \
  && h_pass "assistente prepara a matrícula antes da borda e sobe o possessio-enroll" || h_failed "ordem do assistente na matrícula"
grep -q 'deploy/sql/enroll-write-side.sql deploy/sql/maintenance.sql deploy/container/devices.sh' "$C/bundle.sh" && h_pass "pacote com o SQL do enroll, da manutenção e o devices.sh" || h_failed "pacote sem o SQL da matrícula"
grep -q 'enroll|$PKI/enroll/enroll.crt|$SEC/enroll-tls.key' "$C/certs.sh" && grep -q 'for s in postgres vault redis collector keycloak enroll waf csp egress gate envoy; do' "$C/certs.sh" \
  && h_pass "certs.sh renova e reinicia o possessio-enroll" || h_failed "certs.sh sem o possessio-enroll"

rm -rf "$T"
printf '%s: %d/%d\n' "$(basename "$0")" $((H_COUNT - H_FAILS)) "$H_COUNT"
[ "$H_FAILS" -eq 0 ]
