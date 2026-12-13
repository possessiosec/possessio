#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-H11, BK-H12: non-root, raiz só leitura, sem capabilities, no-new-privileges, seccomp.
. "$(dirname "$0")/lib.sh"
h_sandbox
S="$H_DIR/check-runtime.sh"
F="$H_TEST/fixtures/runtime"

h_run "$S" "$F/compose-good.yaml"; h_expect "Compose endurecido (âncora YAML e listas em bloco) passa" 0
h_run "$S" "$F/compose-nouser.yaml"; h_expect "sem user é recusado" 1 "user"
h_run "$S" "$F/compose-root.yaml"; h_expect "user 0 é recusado" 1 "root"
h_run "$S" "$F/compose-rootname.yaml"; h_expect "user root é recusado" 1 "root"
h_run "$S" "$F/compose-writable.yaml"; h_expect "sem read_only é recusado" 1 "read_only"
h_run "$S" "$F/compose-caps.yaml"; h_expect "sem cap_drop ALL é recusado" 1 "cap_drop"
h_run "$S" "$F/compose-capadd.yaml"; h_expect "cap_add além de NET_BIND_SERVICE é recusado" 1 "SYS_ADMIN"
h_run "$S" "$F/compose-nnp.yaml"; h_expect "sem no-new-privileges é recusado" 1 "no-new-privileges"
h_run "$S" "$F/compose-seccomp.yaml"; h_expect "seccomp unconfined é recusado" 1 "seccomp"
h_run "$S" "$F/compose-privileged.yaml"; h_expect "privileged é recusado" 1 "privileged"
h_run "$S" "$F/k8s-good.yaml"; h_expect "Deployment endurecido passa" 0
h_run "$S" "$F/k8s-writable.yaml"; h_expect "readOnlyRootFilesystem false é recusado" 1 "readOnlyRootFilesystem"
h_run "$S" "$F/k8s-root.yaml"; h_expect "runAsNonRoot false ou runAsUser 0 é recusado" 1 "root"
h_run "$S" "$F/k8s-noseccomp.yaml"; h_expect "sem seccompProfile é recusado" 1 "seccomp"
h_run "$S" "$F/k8s-caps.yaml"; h_expect "sem drop ALL em todo contêiner é recusado" 1 "capabilities"
h_run "$S" "$F/k8s-escalation.yaml"; h_expect "allowPrivilegeEscalation true é recusado" 1 "allowPrivilegeEscalation"
# BK-EX32, BK-EX33: a borda (envoy, waf) exige seccomp e AppArmor próprios, também quando sobrescreve a âncora.
h_run "$S" "$F/compose-edge-good.yaml"; h_expect "envoy e waf com seccomp e AppArmor próprios passam" 0
h_run "$S" "$F/compose-edge-noprofile.yaml"; h_expect "envoy sem seccomp próprio é recusado" 1 "seccomp"
h_run "$S" "$F/compose-edge-apparmor.yaml"; h_expect "waf com AppArmor genérico é recusado" 1 "apparmor=possessio-waf"
h_run "$S" "$F/compose-edge-wrongprofile.yaml"; h_expect "waf com o seccomp do envoy é recusado" 1 "possessio-waf.json"
h_run "$S" "$F/compose-edge-nnp.yaml"; h_expect "override do security_opt sem no-new-privileges é recusado" 1 "no-new-privileges"
h_run "$S" "$F/k8s-edge-good.yaml"; h_expect "Deployment do envoy com Localhost próprio passa" 0
h_run "$S" "$F/k8s-edge-runtimedefault.yaml"; h_expect "envoy com seccomp RuntimeDefault é recusado" 1 "possessio/envoy.json"
h_run "$S" "$F/k8s-edge-apparmor.yaml"; h_expect "waf com AppArmor RuntimeDefault é recusado" 1 "possessio-waf"
h_run "$S"; h_expect "o que o repositório entrega em deploy/hardening passa" 0
h_done
