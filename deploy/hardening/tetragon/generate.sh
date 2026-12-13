#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Gera as TracingPolicies do Tetragon da suíte (BK-H31, critério 4 do hardening §4) a partir da tabela abaixo.
# Uma política por componente e motivo, nome possessio-<componente>-<motivo>, filtrada pelo rótulo de pod
# possessio.component; os sidecars de identidade (spiffe-helper, vault-agent) ficam de fora pelo nome do contêiner,
# o resto (contêiner principal, contêiner efêmero de kubectl debug) é coberto.
#   monitor/  só evento (action Post): é por onde se começa
#   enforce/  mesmo evento e Sigkill no exec inesperado e na leitura de chave por outro processo
#   optional/<componente>/{monitor,enforce}/  componentes opcionais (hoje o Keycloak, S-0018 1B): aplique só se instalar
# Os eventos saem no export JSON padrão do Tetragon (/var/run/cilium/tetragon/tetragon.log) como process_kprobe,
# com policy_name e pod.pod_labels; os process_exec saem sempre, sem política.
#
#   deploy/hardening/tetragon/generate.sh [DIR]     # padrão: o diretório deste script
#
# CIDRs são os de exemplo das NetworkPolicies (k8s/base/networkpolicies.yaml); troque nos dois lugares.
set -eu
out=${1:-$(cd "$(dirname "$0")" && pwd)}
mkdir -p "$out/monitor" "$out/enforce"

# componente|operador do exec|binários permitidos|prefixos graváveis|destinos permitidos|portas permitidas|prefixos de chave
TABLE='gate|NotEqual|/possessio-gate|/tmp/,/dev/|127.0.0.0/8,10.96.0.0/12,10.30.0.10/32,10.30.0.11/32|53,443,5432,6379,8200,8443|/run/secrets/,/run/spire/svid/,/etc/possessio/tls/
guard|NotEqual|/possessio-guard|/tmp/,/dev/|127.0.0.0/8,10.96.0.0/12|53,9191|/run/secrets/,/run/spire/svid/
deceive|NotEqual|/possessio-deceive|/tmp/,/dev/|127.0.0.0/8,10.96.0.0/12|53,9191|/run/secrets/,/run/spire/svid/
envoy|NotEqual|/usr/local/bin/envoy|/tmp/,/dev/|127.0.0.0/8,10.96.0.0/12,10.20.0.0/16|53,443,8443,9002,9191|/etc/possessio/tls/,/run/spire/agent-sockets/
enroll|NotEqual|/possessio-enroll|/tmp/,/dev/|127.0.0.0/8,10.96.0.0/12|53,5432,6379,9000|/run/secrets/,/run/spire/svid/
pki|NotEqual|/usr/local/bin/step-ca|/tmp/,/dev/,/home/step/db/|127.0.0.0/8,10.96.0.0/12,10.30.0.12/32|53,443|/run/secrets/,/home/step/secrets/
keycloak|NotPrefix|/usr/lib/jvm/|/tmp/,/dev/,/opt/keycloak/data/|127.0.0.0/8,10.96.0.0/12|53,5432,9002|/run/secrets/,/etc/possessio/tls/
updater|NotPrefix|/usr/lib/jvm/|/tmp/,/dev/|127.0.0.0/8,10.96.0.0/12,10.40.0.0/24|53,443|/run/secrets/'

list() { # "a,b" -> linhas YAML de lista com recuo $2
  printf '%s\n' "$1" | tr ',' '\n' | while IFS= read -r v; do printf '%s- "%s"\n' "$2" "$v"; done
}

header() { # arquivo nome componente motivo modo
  cat >"$1" <<EOF
# Gerado por deploy/hardening/tetragon/generate.sh; não edite à mão.
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: $2
  labels:
    possessio.component: $3
    possessio.reason: $4
    possessio.mode: $5
spec:
  podSelector:
    matchLabels:
      possessio.component: $3
  containerSelector:
    matchExpressions:
      - key: name
        operator: NotIn
        values: ["spiffe-helper", "vault-agent"]
EOF
}

actions() { # modo matar? recuo
  printf '%smatchActions:\n%s  - action: Post\n' "$3" "$3"
  if [ "$1" = enforce ] && [ "$2" = kill ]; then printf '%s  - action: Sigkill\n' "$3"; fi
}

printf '%s\n' "$TABLE" | while IFS='|' read -r c op bins writes cidrs ports keys; do
  for mode in monitor enforce; do
    case "$c" in
      keycloak) d="$out/optional/$c/$mode"; mkdir -p "$d" ;;  # opcional: fora do padrão (S-0018 1A)
      *) d="$out/$mode" ;;
    esac

    # 1. exec inesperado: qualquer binário além do serviço (shell incluído). Sigkill em enforce.
    f="$d/possessio-$c-exec.yaml"
    header "$f" "possessio-$c-exec" "$c" exec "$mode"
    {
      echo "  kprobes:"
      echo "    - call: security_bprm_creds_for_exec"
      echo "      syscall: false"
      echo "      args:"
      echo "        - index: 0"
      echo "          type: linux_binprm"
      echo "      selectors:"
      echo "        - matchArgs:"
      echo "            - index: 0"
      echo "              operator: $op"
      echo "              values:"
      list "$bins" "                "
      actions "$mode" kill "          "
    } >>"$f"

    # 2. escrita fora dos volumes permitidos (MAY_WRITE = 2). Só evento, nos dois modos.
    f="$d/possessio-$c-write.yaml"
    header "$f" "possessio-$c-write" "$c" write "$mode"
    {
      echo "  kprobes:"
      echo "    - call: security_file_permission"
      echo "      syscall: false"
      echo "      args:"
      echo "        - index: 0"
      echo "          type: file"
      echo "        - index: 1"
      echo "          type: int"
      echo "      selectors:"
      echo "        - matchArgs:"
      echo "            - index: 0"
      echo "              operator: NotPrefix"
      echo "              values:"
      list "$writes" "                "
      echo "            - index: 1"
      echo "              operator: Mask"
      echo "              values: [\"2\"]"
      actions "$mode" nokill "          "
    } >>"$f"

    # 3. connect de saída fora dos pares (Redis, PostgreSQL, KMS, JWKS, backend): destino OU porta fora da lista.
    f="$d/possessio-$c-egress.yaml"
    header "$f" "possessio-$c-egress" "$c" egress "$mode"
    {
      echo "  kprobes:"
      echo "    - call: tcp_connect"
      echo "      syscall: false"
      echo "      args:"
      echo "        - index: 0"
      echo "          type: sock"
      echo "      selectors:"
      echo "        - matchArgs:"
      echo "            - index: 0"
      echo "              operator: NotDAddr"
      echo "              values:"
      list "$cidrs" "                "
      actions "$mode" nokill "          "
      echo "        - matchArgs:"
      echo "            - index: 0"
      echo "              operator: NotDPort"
      echo "              values:"
      list "$ports" "                "
      actions "$mode" nokill "          "
    } >>"$f"

    # 4. leitura de chave e segredo por processo que não é o serviço (MAY_READ = 4). Sigkill em enforce.
    f="$d/possessio-$c-keyread.yaml"
    header "$f" "possessio-$c-keyread" "$c" keyread "$mode"
    bop=NotIn
    [ "$op" = NotPrefix ] && bop=NotPrefix
    {
      echo "  kprobes:"
      echo "    - call: security_file_permission"
      echo "      syscall: false"
      echo "      args:"
      echo "        - index: 0"
      echo "          type: file"
      echo "        - index: 1"
      echo "          type: int"
      echo "      selectors:"
      echo "        - matchBinaries:"
      echo "            - operator: $bop"
      echo "              values:"
      list "$bins" "                "
      echo "          matchArgs:"
      echo "            - index: 0"
      echo "              operator: Prefix"
      echo "              values:"
      list "$keys" "                "
      echo "            - index: 1"
      echo "              operator: Mask"
      echo "              values: [\"4\"]"
      actions "$mode" kill "          "
    } >>"$f"
  done
done
# Fora do Kubernetes (Compose, S-0040 BK-CD27): o Tetragon não conhece pods. O filtro é o binário do serviço, com o
# caminho visto dentro do contêiner; um exec feito por ele é inesperado (nenhum dos três abre outro programa).
# Só exec: escrita, saída e leitura de chave dependem de caminhos e endereços que mudam por host.
#   standalone/monitor   evento   standalone/enforce   evento e Sigkill (install.sh só depois de uma rodada em monitor)
mkdir -p "$out/standalone/monitor" "$out/standalone/enforce"
printf '%s\n' "gate|/possessio-gate" "waf|/possessio-waf" "envoy|/usr/local/bin/envoy" | while IFS='|' read -r c bin; do
  for mode in monitor enforce; do
    f="$out/standalone/$mode/possessio-$c-exec-$mode.yaml"
    cat >"$f" <<EOF
# Gerado por deploy/hardening/tetragon/generate.sh; não edite à mão.
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: possessio-$c-exec-$mode
  labels:
    possessio.component: $c
    possessio.reason: exec
    possessio.mode: $mode
    possessio.scope: standalone
spec:
  kprobes:
    - call: security_bprm_creds_for_exec
      syscall: false
      args:
        - index: 0
          type: linux_binprm
      selectors:
        - matchBinaries:
            - operator: In
              values:
                - "$bin"
EOF
    actions "$mode" kill "          " >>"$f"
    # Base provisória (S-0053, BK-PB07): connect de saída fora dos destinos do host. install.sh troca o marcador pela
    # lista do host (loopback, redes do Docker e --egress-allow); um shell reverso para fora morre no connect.
    f="$out/standalone/$mode/possessio-$c-egress-$mode.yaml"
    cat >"$f" <<EOF
# Gerado por deploy/hardening/tetragon/generate.sh; não edite à mão.
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: possessio-$c-egress-$mode
  labels:
    possessio.component: $c
    possessio.reason: egress
    possessio.mode: $mode
    possessio.scope: standalone
spec:
  kprobes:
    - call: tcp_connect
      syscall: false
      args:
        - index: 0
          type: sock
      selectors:
        - matchBinaries:
            - operator: In
              values:
                - "$bin"
          matchArgs:
            - index: 0
              operator: NotDAddr
              values:
                - "POSSESSIO_EGRESS_ALLOW"
EOF
    actions "$mode" kill "          " >>"$f"
  done
done
echo "tetragon: políticas em $out/monitor, $out/enforce e $out/standalone"
