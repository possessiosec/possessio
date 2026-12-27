# shellcheck shell=bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Troca de componente sem derrubar o tráfego (S-0047, BK-OP61..BK-OP68), usada pelo start.sh com a pilha já no ar:
#
#   gate, waf, csp    o novo sobe ao lado do antigo; o Envoy só manda pedido a quem responde que está pronto e aumenta
#                     a parte do novo aos poucos; o antigo avisa que vai sair, termina o que tem na mão e só então para.
#   envoy             um segundo Envoy sobe com a configuração e a imagem novas; as conexões novas da porta 8443 vão
#                     para ele enquanto o contêiner da porta é recriado, e voltam depois.
#   redis, postgres   não dá para ter dois: o Envoy responde "em manutenção" (503 com Retry-After) até tudo voltar.
#                     Nesse tempo nenhum pedido chega ao WAF, ao gate nem à aplicação.
#
# Só é lido pelo start.sh, que define dc (comando do Compose) e files. Nada aqui abre a borda: o que não dá para trocar
# lado a lado é trocado no lugar, como sempre foi, e sem página quando o Envoy em execução não a conhece.

zd_next=possessio-edge-next
zd_mark=possessio-edge-swap
zd_id="" zd_watch=""
# Troca de gate, waf ou csp em curso: serviço, contêiner que estava no ar e o novo (zd_roll_abort).
zd_roll_svc="" zd_roll_old="" zd_roll_new=""
zd_data=${POSSESSIO_DATA_DIR:-/srv/possessio}
zd_conf=${POSSESSIO_CONFIG_DIR:-/etc/possessio}
# Fora do caminho do pedido: parar por uns segundos não aparece para quem usa a aplicação. A matrícula de
# aparelhos recusa cadastro novo nesses segundos, e a jaula só recebe quem ataca.
zd_offpath=" collector console telemetry history csp-auto enroll trap "

zd_say() { echo "start: $*" >&2; }
zd_up() { "${dc[@]}" "${files[@]}" up -d --no-build --pull never --no-deps "$@"; }
zd_ids() { "${dc[@]}" "${files[@]}" ps -q "$1" 2>/dev/null; }
zd_get() { docker inspect -f "$2" "$1" 2>/dev/null; }

# zd_changed <serviço>: 0 quando o contêiner no ar não é o que o Compose subiria agora.
zd_changed() {
  local id want
  id=$(zd_ids "$1" | head -1)
  [ -n "$id" ] || return 1 # não está no ar: o up do fim cria, sem nada a trocar
  want=$("${dc[@]}" "${files[@]}" config --hash "$1" 2>/dev/null | awk '{ print $NF }')
  [ -n "$want" ] && [ "$(zd_get "$id" '{{index .Config.Labels "com.docker.compose.config-hash"}}')" != "$want" ]
}

# ------------------------------------------------------------------------------------------------ página de manutenção

# zd_loaded: o arquivo de borda que o Envoy no ar leu. É o da configuração ou, quando o apps.sh refresh acabou de o
# trocar e o Envoy ainda não foi recriado, a cópia .prev, que o apps.sh guarda com a data original.
zd_loaded() {
  local id cfg=${POSSESSIO_ENVOY_CONFIG:-} started new old
  id=$(zd_ids envoy | head -1); [ -n "$id" ] && [ -n "$cfg" ] || return 1
  started=$(date -d "$(zd_get "$id" '{{.State.StartedAt}}')" +%s 2>/dev/null) || return 1
  new=$(stat -c %Y "$cfg" 2>/dev/null) || return 1
  [ "$started" -lt "$new" ] || { echo "$cfg"; return 0; }
  old=$(stat -c %Y "$cfg.prev" 2>/dev/null) && [ -f "${edge_pending:-}" ] && [ "$started" -ge "$old" ] && echo "$cfg.prev"
}

# zd_knows_page: o Envoy no ar já leu uma borda com o filtro da página (BK-OP63).
zd_knows_page() {
  local cfg
  [ -d "$zd_data/envoy-runtime" ] && cfg=$(zd_loaded) && grep -q 'abort_percent_runtime: possessio.maintenance.percent' "$cfg"
}

# zd_point <pasta>: troca o link que o Envoy observa. Tem de ser um rename: apagar o link não avisa o Envoy.
zd_point() {
  local root="$zd_data/envoy-runtime"
  rm -f "$root/.maintenance.new"
  ln -s "$1" "$root/.maintenance.new" && mv -Tf "$root/.maintenance.new" "$root/maintenance"
}

page_on() {
  local root="$zd_data/envoy-runtime" max=${POSSESSIO_MAINTENANCE_MAX:-600}
  zd_id="maintenance-on-$$-$(date +%s)"
  (umask 027; mkdir -p "$root/$zd_id/envoy/possessio/maintenance" && printf 100 >"$root/$zd_id/envoy/possessio/maintenance/percent") \
    && zd_point "$zd_id" || { zd_say "aviso, não consegui ligar a página de manutenção"; zd_id=""; return 1; }
  # Se este script morrer no meio, a página sai sozinha depois do teto; a proteção continua a mesma sem ela.
  ( t=0; while [ "$t" -lt "$max" ]; do sleep 5; t=$((t + 5)); done
    [ "$(readlink "$root/maintenance")" = "$zd_id" ] && page_clear ) >/dev/null 2>&1 &
  zd_watch=$!
  zd_say "página de manutenção no ar"
  sleep 1 # o Envoy lê a troca do link em bem menos que isso
}

page_clear() {
  local root="$zd_data/envoy-runtime" d
  [ -L "$root/maintenance" ] || return 0
  (umask 027; mkdir -p "$root/maintenance-off/envoy") && zd_point maintenance-off || return 1
  for d in "$root"/maintenance-on-*; do [ -d "$d" ] && rm -rf "$d"; done
  return 0
}

# zd_exit: saída do start.sh, de qualquer jeito que ela venha: desfaz a troca em curso, acerta a borda e tira a página.
zd_exit() {
  zd_roll_abort || true
  zd_edge_settle 5 || true
  page_off
}

page_off() {
  if [ -n "$zd_watch" ]; then kill "$zd_watch" 2>/dev/null; zd_watch=""; fi
  page_clear || { zd_say "ALARME, a página de manutenção não saiu do ar: rode start.sh de novo"; return 1; }
  if [ -n "$zd_id" ]; then zd_say "página de manutenção fora do ar"; zd_id=""; fi
}

# -------------------------------------------------------------------------------------------------- gate, waf e csp

# zd_ready <serviço> <id>: o contêiner está no ar e diz que está pronto.
zd_ready() {
  local ip port
  [ "$(zd_get "$2" '{{.State.Running}} {{.RestartCount}}')" = "true 0" ] || return 1
  case "$1" in
    gate) [ "$(zd_get "$2" '{{if .State.Health}}{{.State.Health.Status}}{{end}}')" = healthy ]; return ;;
    waf) port=9004 ;;
    csp) port=9005 ;;
    *) return 1 ;;
  esac
  ip=$(zd_get "$2" '{{range .NetworkSettings.Networks}}{{println .IPAddress}}{{end}}' | head -1)
  [ -n "$ip" ] && curl -fsS --noproxy '*' -m 2 -o /dev/null "http://$ip:$port/readyz" 2>/dev/null
}

# zd_rollable <serviço>: os dois lados sabem trocar de lugar, e a borda sabe escolher entre os dois.
zd_rollable() {
  local id
  case "$1" in gate|waf|csp) ;; *) return 1 ;; esac
  id=$(zd_ids "$1"); [ -n "$id" ] && [ "$(printf '%s\n' "$id" | wc -l)" -eq 1 ] || return 1
  [ "$(zd_get "$id" '{{index .Config.Labels "possessio.handover"}}')" = 1 ] || return 1
  zd_knows_page && zd_ready "$1" "$id" || return 1
  # O cadastro de passkeys em arquivo (S-0018) é lido na partida e gravado inteiro: dois gates perderiam registro.
  [ "$1" != gate ] || ! grep -q '"reonboard"' "$zd_conf/possessio-gate.json" 2>/dev/null || return 1
  [ "$1" != gate ] || zd_gate_current "$id"
}

# zd_gate_current <id>: o gate no ar subiu depois da última gravação do possessio-gate.json (BK-OP125). O arquivo é
# montado sozinho, e um gate segue lendo o que existia quando subiu mesmo depois de o arquivo ser trocado: com um mais
# novo, o antigo e o novo atenderiam lado a lado com regras diferentes, sem a borda saber qual é qual. Aí a troca é no
# lugar, sob a página. Mesmo segundo conta como mais novo; sem data legível, também. Vale a mais nova entre a data do conteúdo
# e a da troca do arquivo: uma cópia de segurança devolvida traz a data velha.
zd_gate_current() {
  local started changed renamed
  started=$(date -d "$(zd_get "$1" '{{.State.StartedAt}}')" +%s 2>/dev/null) || return 1
  read -r changed renamed <<<"$(stat -c '%Y %Z' "$zd_conf/possessio-gate.json" 2>/dev/null)" && [ -n "$renamed" ] || return 1
  [ "$started" -gt "$changed" ] && [ "$started" -gt "$renamed" ]
}

# zd_drop <id>: para e tira um contêiner; 1 quando ele continua lá.
zd_drop() {
  docker stop -t 30 "$1" >/dev/null 2>&1
  docker rm -f "$1" >/dev/null 2>&1 || [ -z "$(zd_get "$1" '{{.Id}}')" ]
}

# zd_roll_abort: desfaz a troca em curso, com todo contêiner do serviço que não é o que estava no ar. Roda quando o novo
# não fica pronto e na saída do start.sh, também quando ele morre no meio (timeout do systemd, Ctrl-C).
zd_roll_abort() {
  local id rc=0
  [ -n "$zd_roll_svc" ] || return 0
  for id in $( { [ -z "$zd_roll_new" ] || echo "$zd_roll_new"; zd_ids "$zd_roll_svc"; } | sort -u); do
    [ "$id" = "$zd_roll_old" ] && continue
    zd_drop "$id" || { zd_say "ALARME, $zd_roll_svc: o novo ($id) não saiu: rode start.sh de novo"; rc=1; }
  done
  zd_roll_svc="" zd_roll_new=""
  return "$rc"
}

# zd_edge_sees <serviço> <id>: o Envoy da porta já escolhe o novo (passou no teste de saúde dele, BK-OP64). Sem acesso à
# administração do Envoy (sem root ou nsenter) fica o que o Docker diz.
zd_edge_sees() {
  local port ip
  port=$(zd_ids envoy | head -1)
  [ -n "$port" ] && zd_admin "$port" /ready >/dev/null || return 0
  ip=$(zd_get "$2" '{{range .NetworkSettings.Networks}}{{println .IPAddress}}{{end}}' | grep -v '^$')
  [ -n "$ip" ] || return 1
  zd_admin "$port" /clusters | grep -qE "^possessio_$1::($(printf '%s' "$ip" | tr '\n' '|' | sed 's/[.]/[.]/g')):[0-9]+::health_flags::healthy$"
}

# rollover <serviço>: 0 com o novo sozinho no ar; 1 com o antigo sozinho no ar, como estava.
rollover() {
  local svc=$1 old new="" id i steady=1 watch=${POSSESSIO_ROLLOVER_WATCH:-28}
  old=$(zd_ids "$svc")
  [ -n "$old" ] || return 1
  zd_roll_svc=$svc zd_roll_old=$old zd_roll_new=""
  zd_say "$svc: subindo o novo ao lado do que está no ar"
  zd_up --no-recreate --scale "$svc=2" "$svc" >&2 || true
  for id in $(zd_ids "$svc"); do [ "$id" = "$old" ] || new=$id; done
  zd_roll_new=$new
  if [ -n "$new" ]; then
    for ((i = 0; i < 90; i++)); do
      zd_ready "$svc" "$new" && break
      [ "$(zd_get "$new" '{{.RestartCount}}')" -lt 3 ] 2>/dev/null || break # cai e volta: não vai ficar pronto
      sleep 1
    done
    # O Envoy descobre o novo em até 5 s e aumenta a parte dele durante 20 s: só depois disso o antigo sai. Uma falha
    # nesse tempo basta: quem oscila não fica com o tráfego.
    for ((i = 0; i < watch; i++)); do zd_ready "$svc" "$new" || { steady=""; break; }; sleep 1; done
    if [ -n "$steady" ] && zd_ready "$svc" "$new" && zd_edge_sees "$svc" "$new"; then
      zd_roll_svc="" # daqui em diante o novo fica: morrer agora deixa os dois no ar, nunca nenhum
      zd_drop "$old" || zd_say "ALARME, $svc: o antigo ($old) não saiu; os dois atendem até o próximo start.sh"
      zd_say "$svc: trocado sem parar"
      return 0
    fi
    docker logs --tail 20 "$new" >&2 2>&1
  fi
  zd_roll_abort
  zd_say "$svc: o novo não ficou pronto; o que estava no ar continua"
  return 1
}

# ---------------------------------------------------------------------------------------------------------------- envoy

zd_ipt() { "${POSSESSIO_IPTABLES:-iptables}" -w 5 "$@"; }
# zd_admin <id> <caminho> [curl...]: a administração do Envoy só escuta no loopback do contêiner.
zd_admin() {
  local pid; pid=$(zd_get "$1" '{{.State.Pid}}'); [ "${pid:-0}" -gt 0 ] || return 1
  nsenter -t "$pid" -n curl -fsS --noproxy '*' -m 2 "${@:3}" "http://127.0.0.1:9901$2" 2>/dev/null
}
zd_public_ip() {
  zd_get "$1" '{{range $n, $v := .NetworkSettings.Networks}}{{println $n $v.IPAddress}}{{end}}' | awk '$1 ~ /_public$/ { print $2; exit }'
}

# zd_redirect_off: tira as regras desta troca, e as de uma troca interrompida.
zd_redirect_off() {
  local t c r a
  for t in "nat PREROUTING" "nat OUTPUT" "filter FORWARD"; do
    c=${t#* } t=${t% *}
    while r=$(zd_ipt -t "$t" -S "$c" 2>/dev/null | grep -- "--comment $zd_mark" | head -1) && [ -n "$r" ]; do
      read -ra a <<<"${r#-A }" # a regra sai do iptables já em argumentos, sem aspas nem espaço dentro deles
      zd_ipt -t "$t" -D "${a[@]}" || return 1
    done
  done
}

# zd_redirect_on <ip do novo> <ip do antigo>: conexões novas da porta pública vão para o novo; as abertas ficam onde
# estão (conntrack). A liberação entra depois da DOCKER-USER: bloqueio do fail2ban continua valendo.
zd_redirect_on() {
  local n m=(-m comment --comment "$zd_mark")
  n=$(zd_ipt -S FORWARD | grep -v '^-P' | grep -n -- '-j DOCKER-USER' | head -1 | cut -d: -f1)
  zd_ipt -I FORWARD "$((${n:-0} + 1))" -d "$1" -p tcp --dport 8443 "${m[@]}" -j ACCEPT \
    && zd_ipt -t nat -I OUTPUT 1 -d "$2" -p tcp --dport 8443 "${m[@]}" -j DNAT --to-destination "$1:8443" \
    && zd_ipt -t nat -I OUTPUT 1 ! -d 127.0.0.0/8 -p tcp --dport 8443 -m addrtype --dst-type LOCAL "${m[@]}" -j DNAT --to-destination "$1:8443" \
    && zd_ipt -t nat -I PREROUTING 1 -p tcp --dport 8443 -m addrtype --dst-type LOCAL "${m[@]}" -j DNAT --to-destination "$1:8443"
}

# zd_edge_ready ID [SEGUNDOS]: espera o Envoy ID ficar pronto, até SEGUNDOS (padrão POSSESSIO_EDGE_WAIT ou 60).
zd_edge_ready() {
  local i
  for ((i = 0; i < ${2:-${POSSESSIO_EDGE_WAIT:-60}}; i++)); do
    [ "$(zd_get "$1" '{{.State.Running}}')" = true ] || return 1
    [ "$(zd_admin "$1" /ready)" = LIVE ] && zd_admin "$1" /clusters | grep -q '^possessio_gate::.*::health_flags::healthy$' && return 0
    sleep 1
  done
  return 1
}

# zd_drain <id>: pede a cada cliente que abra a próxima conexão de novo e espera as que ainda têm pedido.
zd_drain() {
  local i n
  zd_admin "$1" /healthcheck/fail -X POST >/dev/null || return 0
  for ((i = 0; i < ${POSSESSIO_EDGE_DRAIN:-15}; i++)); do
    n=$(zd_admin "$1" '/stats?filter=^http.edge.downstream_cx_active$' | awk '{ print $NF }')
    [ "${n:-0}" = 0 ] && return 0
    sleep 1
  done
}

zd_edge_cleanup() {
  zd_redirect_off || zd_say "ALARME, regra $zd_mark ainda no iptables: rode start.sh de novo"
  docker rm -f "$zd_next" >/dev/null 2>&1
  return 0
}

# zd_edge_settle <espera>: desvio e segundo Envoy saem juntos (BK-OP66), menos quando o segundo atende e o da porta não
# está pronto: tirar o desvio aí fecharia a porta, ou a abriria para quem não passou no teste. Os dois ficam, com alarme.
zd_edge_settle() {
  local port
  zd_edge_able || return 0
  if [ "$(zd_get "$zd_next" '{{.State.Running}}')" = true ]; then
    port=$(zd_ids envoy | head -1)
    if [ -z "$port" ] || ! zd_edge_ready "$port" "$1"; then
      zd_say "ALARME, o Envoy da porta não está pronto: as conexões seguem no segundo ($zd_next) até o próximo start.sh"
      return 1
    fi
  fi
  zd_edge_cleanup
}

zd_edge_able() {
  [ "$(id -u)" = 0 ] && [ "${dc[*]}" = "docker compose" ] || return 1
  command -v nsenter >/dev/null && command -v curl >/dev/null && command -v "${POSSESSIO_IPTABLES:-iptables}" >/dev/null || return 1
  # Com as regras do Docker em nftables, a ordem entre as dele e as nossas não é garantida.
  case "$(docker info -f '{{if .FirewallBackend}}{{.FirewallBackend.Driver}}{{end}}' 2>/dev/null)" in *nftables*) return 1 ;; esac
  zd_ipt -t nat -S DOCKER >/dev/null 2>&1
}

# edge_swap: 0 com o Envoy novo na porta; 1 com o antigo na porta, como estava; 2 quando este servidor não permite a
# troca lado a lado (Podman, sem root, sem iptables): o up recria no lugar.
edge_swap() {
  local old new nip oip
  old=$(zd_ids envoy | head -1)
  [ -n "$old" ] && [ "$(zd_get "$old" '{{.State.Running}}')" = true ] && zd_edge_able || return 2
  zd_edge_settle 5 || return 2
  zd_say "envoy: subindo o novo ao lado do que está no ar"
  "${dc[@]}" "${files[@]}" run -d -T --no-deps --name "$zd_next" envoy >/dev/null 2>&1 || true
  oip=$(zd_public_ip "$old")
  if ! zd_edge_ready "$zd_next" || ! nip=$(zd_public_ip "$zd_next") || [ -z "$nip" ] || [ -z "$oip" ]; then
    docker logs --tail 5 "$zd_next" 2>&1 | cut -c1-400 >&2
    zd_edge_cleanup
    zd_say "envoy: o novo não ficou pronto; o que estava no ar continua"
    return 1
  fi
  if ! zd_redirect_on "$nip" "$oip"; then zd_edge_cleanup; zd_say "envoy: o iptables recusou o desvio; troca no lugar"; return 2; fi
  zd_drain "$old"
  if ! zd_up --force-recreate envoy >&2 || ! new=$(zd_ids envoy | head -1) || [ -z "$new" ] || ! zd_edge_ready "$new"; then
    zd_say "envoy: o contêiner da porta não voltou"
    zd_edge_settle 1 || true # o segundo, que passou no teste, segue com as conexões
    return 1
  fi
  zd_redirect_off || { zd_say "ALARME, o desvio $zd_mark não saiu do iptables"; return 1; }
  zd_drain "$zd_next"
  docker rm -f "$zd_next" >/dev/null 2>&1
  zd_say "envoy: trocado sem fechar a porta"
}

# -------------------------------------------------------------------------------------------------------------- roteiro

# zd_plan <argumentos do up>: troca o que dá para trocar com a pilha no ar e deixa em up_args o que falta para o up do
# start.sh (up_skip=1: nada). Usa e atualiza edge_changed e acl_migrated. Um 1 aqui é uma troca que falhou.
zd_plan() {
  local a force="" named=() opts=() todo=() svc hold=() roll=() edge="" rest=() rc
  up_args=("$@") up_skip=""
  # Sobra de uma subida interrompida sai antes de qualquer coisa.
  page_clear || true
  zd_edge_settle 5 || true
  [ "${POSSESSIO_ROLLOVER:-on}" = on ] && [ -n "$(zd_ids envoy)" ] || return 0
  for a in "$@"; do
    case "$a" in --force-recreate) force=1; opts+=("$a") ;; -*) opts+=("$a") ;; *) named+=("$a") ;; esac
  done
  [ -z "$force" ] || [ ${#named[@]} -gt 0 ] || return 0
  if [ ${#named[@]} -gt 0 ]; then todo=("${named[@]}")
  else while IFS= read -r svc; do todo+=("$svc"); done < <("${dc[@]}" "${files[@]}" config --services 2>/dev/null); fi
  for svc in "${todo[@]}"; do
    case "$zd_offpath" in *" $svc "*) continue ;; esac
    if [ "$svc" = envoy ]; then { [ -n "$force$edge_changed" ] || zd_changed envoy; } && edge=1; continue; fi
    [ -n "$(zd_ids "$svc")" ] || continue
    if [ "$svc" = redis ] && [ -n "$acl_migrated" ]; then hold+=(redis); continue; fi
    [ -n "$force" ] || zd_changed "$svc" || continue
    if zd_rollable "$svc"; then roll+=("$svc"); else hold+=("$svc"); fi
  done
  if [ ${#hold[@]} -gt 0 ]; then
    # Com a página no ar não há tráfego a poupar: tudo é trocado de uma vez e ela dura menos.
    if zd_knows_page && page_on; then hold+=(${roll[@]+"${roll[@]}"}); roll=(); fi
    zd_say "troca no lugar: ${hold[*]}"
    zd_up --force-recreate --wait --wait-timeout "${POSSESSIO_HOLD_WAIT:-120}" "${hold[@]}" >&2 || { zd_say "não voltou: ${hold[*]}"; return 1; }
    case " ${hold[*]} " in *" redis "*) acl_migrated="" ;; esac
  fi
  for svc in ${roll[@]+"${roll[@]}"}; do
    # --force-recreate com a mesma configuração: o Compose só cria o segundo, que é o que se quer.
    rollover "$svc" || return 1
  done
  if [ -n "$edge" ]; then
    rc=0; edge_swap || rc=$?
    case "$rc" in
      0) edge_changed=""; rm -f "$edge_pending" ;;
      1) return 1 ;;
      2) edge="" ;;
    esac
  fi
  [ ${#named[@]} -gt 0 ] || return 0
  # O que já foi trocado sai da lista: com --force-recreate o up trocaria outra vez.
  for svc in "${named[@]}"; do
    case " ${hold[*]-} ${roll[*]-} ${edge:+envoy} " in *" $svc "*) ;; *) rest+=("$svc") ;; esac
  done
  if [ ${#rest[@]} -eq 0 ]; then up_skip=1; else up_args=(${opts[@]+"${opts[@]}"} "${rest[@]}"); fi
}
