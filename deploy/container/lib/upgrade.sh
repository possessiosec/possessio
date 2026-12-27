# shellcheck shell=sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Assistente rodado sobre uma instalação que já existe (BK-CD87): é uma atualização. Carregado pelo wizard.sh.
# UP_ROOT só nos testes.
UP_CONF=${UP_ROOT:-}/etc/possessio UP_INST=${UP_ROOT:-}/opt/possessio

# up_installed: 0 quando a configuração que o assistente gera já existe inteira.
up_installed() { [ -s "$UP_CONF/apps.env" ] && [ -s "$UP_CONF/possessio-gate.json" ] && [ -s "$UP_CONF/envoy.yaml" ]; }

up_version() { v=$(readlink "$UP_INST/current" 2>/dev/null) || v=""; printf '%s' "${v##*/}"; }

# up_wants: a unidade da pilha deixa de exigir o Docker (BK-OP119) antes de qualquer passo que o reinicie; com Requires,
# o systemd remove os contêineres e depois sobe a versão que estiver apontada, no meio da instalação.
up_wants() {
  u=${UP_ROOT:-}/etc/systemd/system/possessio-stack.service
  grep -qsE '^Requires=(docker\.service|podman\.socket)( |$)' "$u" || return 0
  sed 's/^Requires=/Wants=/' "$u" >"$u.new" && chmod 0644 "$u.new" && mv -f "$u.new" "$u" && systemctl daemon-reload
}

# up_ends <crt>: fim da validade em segundos. date -d no servidor (GNU); date -j onde só há o date do BSD (macOS dos testes).
up_ends() {
  e=$(openssl x509 -in "$1" -noout -enddate 2>/dev/null) || return 1; e=${e#*=}
  date -d "$e" +%s 2>/dev/null || LC_ALL=C date -j -f '%b %e %T %Y %Z' "$e" +%s 2>/dev/null
}

# up_edge_stays <crt instalado> <chave instalada> <files|selfsigned> <crt respondido> <nome da matrícula, ou vazio>: 0 quando
# o certificado público instalado fica: vale, e o respondido não vence depois. O de teste sem o nome da matrícula é refeito.
up_edge_stays() {
  [ -s "$1" ] && [ -s "$2" ] && openssl x509 -in "$1" -noout -checkend 0 >/dev/null 2>&1 || return 1
  if [ "$3" = files ]; then
    a=$(up_ends "$1") && b=$(up_ends "$4") || return 1
    [ "$b" -le "$a" ]; return
  fi
  [ -z "$5" ] || ! openssl x509 -in "$1" -noout -subject | grep -q 'possessio-edge (teste)' \
    || openssl x509 -in "$1" -noout -checkhost "$5" | grep -q 'does match'
}

# up_edge: a borda refeita do apps.env, com o filtro da política do navegador que ela já tem. Mudou: o Envoy é trocado.
# A borda de antes fica em envoy.yaml.antes-da-troca até a subida decidir: se a versão nova não sobe, o up_start a põe
# de volta antes de subir a de antes (a versão de antes não conhece a borda nova).
up_edge() {
  cp -p "$UP_CONF/envoy.yaml" "$UP_CONF/envoy.yaml.antes-da-troca" || return 1
  was=$(cksum <"$UP_CONF/envoy.yaml")
  POSSESSIO_EDGE_RESTART=true sh "$UP_INST/current/deploy/container/apps.sh" refresh "$UP_CONF/apps.env" || return 1
  [ "$was" = "$(cksum <"$UP_CONF/envoy.yaml")" ] || : >"$UP_CONF/envoy-recreate.pending"
}

# up_start <versão de antes>: sobe a pilha inteira, na ordem da troca sem queda. 1 = a nova não subiu e a de antes voltou
# (ou é a mesma versão); 2 = nem a de antes subiu.
up_start() {
  s=deploy/hardening/compose/start.sh a="$UP_CONF/envoy.yaml.antes-da-troca"
  if "$UP_INST/current/$s"; then rm -f "$a"; return 0; fi
  { [ -n "$1" ] && [ "$1" != "$(up_version)" ] && [ -x "$UP_INST/$1/$s" ]; } || return 1
  ln -sfn "$1" "$UP_INST/current"
  # Volta: a borda de antes, e o Envoy recriado com ela na subida da versão de antes.
  if [ -s "$a" ] && ! cmp -s "$a" "$UP_CONF/envoy.yaml"; then
    cp -p "$a" "$UP_CONF/envoy.yaml" && : >"$UP_CONF/envoy-recreate.pending" && rm -f "$a"
  fi
  "$UP_INST/current/$s" && return 1
  return 2
}
