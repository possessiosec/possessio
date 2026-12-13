#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-H11, BK-H12, BK-H21, BK-H22, BK-H51: o que o Kubernetes de referência entrega.
# shellcheck disable=SC2034 # H_RC e H_OUT são lidos por h_expect (lib.sh)
. "$(dirname "$0")/lib.sh"
h_sandbox
K="$H_DIR/k8s"
C="$H_DIR/compose/compose.production.yaml"

grep -q 'pod-security.kubernetes.io/enforce: restricted' "$K/base/namespace.yaml" && h_pass "namespace em PodSecurity restricted (enforce)" || h_failed "namespace em PodSecurity restricted (enforce)"
grep -q 'name: possessio-default-deny' "$K/base/networkpolicies.yaml" && h_pass "NetworkPolicy default-deny" || h_failed "NetworkPolicy default-deny"
for c in envoy waf gate enroll pki updater; do
  if awk -v c="$c" '/^kind: NetworkPolicy/{k=1} k && $0 ~ "podSelector: \\{ matchLabels: \\{ possessio.component: " c " \\} \\}" {f=1} END{exit !f}' "$K/base/networkpolicies.yaml"; then
    h_pass "NetworkPolicy própria para $c"
  else
    h_failed "NetworkPolicy própria para $c"
  fi
done
# Keycloak opcional (S-0018 1B): fora da base, num componente com a NetworkPolicy própria e as regras dos vizinhos.
if grep -v '^#' "$K/base/kustomization.yaml" | grep -q keycloak || [ -e "$K/base/keycloak.yaml" ] \
   || grep -q 'possessio.component: keycloak' "$K/base/networkpolicies.yaml"; then
  h_failed "base sem Keycloak"
else
  h_pass "base sem Keycloak"
fi
grep -q 'kind: Component' "$K/components/keycloak/kustomization.yaml" && grep -q 'name: possessio-keycloak' "$K/components/keycloak/networkpolicies-keycloak.yaml" \
  && grep -q 'name: possessio-gate' "$K/components/keycloak/kustomization.yaml" && h_pass "componente keycloak com NetworkPolicy e regras do gate" || h_failed "componente keycloak"
grep -q 'failureAction: Enforce' "$K/base/kyverno-verify-images.yaml" && grep -q 'mutateDigest: true' "$K/base/kyverno-verify-images.yaml" \
  && h_pass "Kyverno verifyImages em Enforce, com digest" || h_failed "Kyverno verifyImages em Enforce, com digest"
grep -q 'https://slsa.dev/provenance/v1' "$K/base/kyverno-verify-images.yaml" && grep -q 'https://cyclonedx.org/bom' "$K/base/kyverno-verify-images.yaml" \
  && h_pass "Kyverno exige provenance SLSA v1 e SBOM" || h_failed "Kyverno exige provenance SLSA v1 e SBOM"
grep -q '@sha256:' "$K/base/kyverno-require-digest.yaml" && h_pass "Kyverno recusa imagem sem digest" || h_failed "Kyverno recusa imagem sem digest"
grep -q 'automountServiceAccountToken: false' "$K/base/gate.yaml" && h_pass "gate sem token de conta de serviço montado" || h_failed "gate sem token de conta de serviço montado"
grep -q "localhostProfile: possessio/envoy.json" "$K/base/kyverno-edge-sandbox.yaml" && grep -q "localhostProfile: possessio-waf" "$K/base/kyverno-edge-sandbox.yaml" && grep -q "kyverno-edge-sandbox.yaml" "$K/base/kustomization.yaml" \
  && h_pass "Kyverno exige seccomp e AppArmor próprios da borda (BK-EX32)" || h_failed "Kyverno exige seccomp e AppArmor próprios da borda (BK-EX32)"

h_run "$H_DIR/check-runtime.sh" "$C"; h_expect "Compose de produção endurecido" 0
if grep -E '^[[:space:]]+[A-Z_]*(PASSWORD|SECRET|TOKEN)[A-Z_]*:[[:space:]]' "$C" | grep -v '_FILE:' | grep -q .; then
  h_failed "Compose sem segredo em variável (só *_FILE)" "$(grep -E '(PASSWORD|SECRET|TOKEN)' "$C")"
else
  h_pass "Compose sem segredo em variável (só *_FILE)"
fi

if command -v kubectl >/dev/null 2>&1; then
  kubectl kustomize "$K/overlays/production" >"$H_TMP/rendered.yaml" 2>"$H_TMP/err"
    H_RC=$?; H_OUT=$(cat "$H_TMP/err"); h_expect "overlay de produção renderiza (kustomize)" 0
  h_run "$H_DIR/check-runtime.sh" "$H_TMP/rendered.yaml"; h_expect "renderizado endurecido" 0
  h_run "$H_DIR/check-digests.sh" "$H_TMP/rendered.yaml"; h_expect "renderizado por digest" 0
  h_run "$H_DIR/check-digests.sh" --release "$H_TMP/rendered.yaml"; h_expect "release recusa o digest de espaço reservado" 1 "espaço reservado"
  # O kustomize só aceita caminhos relativos ao kustomization: o overlay temporário fica dentro de k8s/.
  kc=$(mktemp -d "$K/.kc-test.XXXXXX")
  printf '%s\n' 'apiVersion: kustomize.config.k8s.io/v1beta1' 'kind: Kustomization' \
    'resources: ["../overlays/production"]' 'components: ["../components/keycloak"]' >"$kc/kustomization.yaml"
  kubectl kustomize "$kc" >"$H_TMP/kc.yaml" 2>"$H_TMP/err"
    H_RC=$?; H_OUT=$(cat "$H_TMP/err"); h_expect "overlay com o Keycloak opcional renderiza" 0
  rm -rf "$kc"
  if grep -q 'name: possessio-keycloak' "$H_TMP/kc.yaml" && grep -q 'possessio.component: keycloak' "$H_TMP/kc.yaml"; then
    h_run "$H_DIR/check-runtime.sh" "$H_TMP/kc.yaml"; h_expect "Keycloak opcional endurecido" 0
  else
    h_failed "Keycloak opcional endurecido" "render sem o Keycloak (vazio ou incompleto)"
  fi
  n=$(grep -c 'git\\.example\\.com/possessio' "$H_TMP/rendered.yaml")
  [ "$n" -eq 3 ] && h_pass "identidade do CI trocada nas três entradas do Kyverno" || h_failed "identidade do CI trocada nas três entradas do Kyverno" "$n"
else
  echo "  (pulado) kubectl ausente: kustomize não renderizado"
fi
h_done
