# Políticas do Tetragon da suíte (BK-H31)

[English](README.md) · **Português (Brasil)**

Uma `TracingPolicy` por componente e motivo, com nome `possessio-<componente>-<motivo>`, que seleciona os pods pelo
rótulo `possessio.component`; cobre todo contêiner (o principal e um efêmero de `kubectl debug`) menos os sidecars de
identidade `spiffe-helper` e `vault-agent`. Geradas por `generate.sh`; não edite o YAML à mão.

- `monitor/`: só evento (`action: Post`). **Comece aqui.** Observe um ciclo de release e então passe para `enforce/`.
- `enforce/`: as mesmas políticas; exec inesperado e leitura de chave também levam `Sigkill`. Aplique um conjunto
  ou o outro (os nomes são os mesmos).
- `optional/keycloak/{monitor,enforce}/`: as políticas do Keycloak, que é opcional (o padrão não sobe IdP; S-0018
  variante 1A). Aplique junto só se a instalação incluir `k8s/components/keycloak`.
- Os eventos saem pelo export JSON padrão do Tetragon (`/var/run/cilium/tetragon/tetragon.log`) como
  `process_kprobe`, com `policy_name` e `pod.pod_labels["possessio.component"]`; `process_exec` sai sempre, sem
  política. `tetragon-values.yaml` configura o export para os namespaces `possessio`. O envio ao SIEM é de outra frente.
- Critério de aceitação 4 do hardening: um shell iniciado no pod do gate dispara `possessio-gate-exec`
  (`security_bprm_creds_for_exec` com binário diferente de `/possessio-gate`). A imagem não tem shell, então
  `kubectl exec ... sh` falha antes de qualquer exec; os caminhos reais são um contêiner efêmero de depuração ou um
  binário que o atacante consiga executar, e os dois geram o evento.
- Os destinos permitidos são os CIDRs de exemplo de `k8s/base/networkpolicies.yaml`; troque os dois juntos.
  guard e deceive rodam hoje dentro do gate; as políticas deles valem quando rodarem como serviço próprio.

```bash
kubectl apply -f deploy/hardening/tetragon/monitor/
kubectl debug -n possessio deploy/possessio-gate -it --profile=restricted --image=cgr.dev/chainguard/busybox@sha256:... -- sh   # gera possessio-gate-exec
kubectl exec -n kube-system ds/tetragon -c tetragon -- tetra getevents -o compact --pods possessio-gate
```

| Política | Motivo do evento | Componente | Modo |
|---|---|---|---|
| `possessio-gate-exec` | processo além do binário do serviço (shell incluído) | `gate` | monitor → enforce: Sigkill |
| `possessio-gate-write` | escrita fora dos volumes permitidos | `gate` | monitor (só evento nos dois) |
| `possessio-gate-egress` | connect de saída fora de Redis, PostgreSQL, KMS, JWKS e backend (endereço ou porta) | `gate` | monitor (só evento nos dois) |
| `possessio-gate-keyread` | leitura de chave ou segredo por processo que não é o serviço | `gate` | monitor → enforce: Sigkill |
| `possessio-guard-exec` | processo além do binário do serviço (shell incluído) | `guard` | monitor → enforce: Sigkill |
| `possessio-guard-write` | escrita fora dos volumes permitidos | `guard` | monitor (só evento nos dois) |
| `possessio-guard-egress` | connect de saída fora de Redis, PostgreSQL, KMS, JWKS e backend (endereço ou porta) | `guard` | monitor (só evento nos dois) |
| `possessio-guard-keyread` | leitura de chave ou segredo por processo que não é o serviço | `guard` | monitor → enforce: Sigkill |
| `possessio-deceive-exec` | processo além do binário do serviço (shell incluído) | `deceive` | monitor → enforce: Sigkill |
| `possessio-deceive-write` | escrita fora dos volumes permitidos | `deceive` | monitor (só evento nos dois) |
| `possessio-deceive-egress` | connect de saída fora de Redis, PostgreSQL, KMS, JWKS e backend (endereço ou porta) | `deceive` | monitor (só evento nos dois) |
| `possessio-deceive-keyread` | leitura de chave ou segredo por processo que não é o serviço | `deceive` | monitor → enforce: Sigkill |
| `possessio-envoy-exec` | processo além do binário do serviço (shell incluído) | `envoy` | monitor → enforce: Sigkill |
| `possessio-envoy-write` | escrita fora dos volumes permitidos | `envoy` | monitor (só evento nos dois) |
| `possessio-envoy-egress` | connect de saída fora de Redis, PostgreSQL, KMS, JWKS e backend (endereço ou porta) | `envoy` | monitor (só evento nos dois) |
| `possessio-envoy-keyread` | leitura de chave ou segredo por processo que não é o serviço | `envoy` | monitor → enforce: Sigkill |
| `possessio-enroll-exec` | processo além do binário do serviço (shell incluído) | `enroll` | monitor → enforce: Sigkill |
| `possessio-enroll-write` | escrita fora dos volumes permitidos | `enroll` | monitor (só evento nos dois) |
| `possessio-enroll-egress` | connect de saída fora de Redis, PostgreSQL, KMS, JWKS e backend (endereço ou porta) | `enroll` | monitor (só evento nos dois) |
| `possessio-enroll-keyread` | leitura de chave ou segredo por processo que não é o serviço | `enroll` | monitor → enforce: Sigkill |
| `possessio-pki-exec` | processo além do binário do serviço (shell incluído) | `pki` | monitor → enforce: Sigkill |
| `possessio-pki-write` | escrita fora dos volumes permitidos | `pki` | monitor (só evento nos dois) |
| `possessio-pki-egress` | connect de saída fora de Redis, PostgreSQL, KMS, JWKS e backend (endereço ou porta) | `pki` | monitor (só evento nos dois) |
| `possessio-pki-keyread` | leitura de chave ou segredo por processo que não é o serviço | `pki` | monitor → enforce: Sigkill |
| `possessio-keycloak-exec` | processo além do binário do serviço (shell incluído) | `keycloak` | monitor → enforce: Sigkill |
| `possessio-keycloak-write` | escrita fora dos volumes permitidos | `keycloak` | monitor (só evento nos dois) |
| `possessio-keycloak-egress` | connect de saída fora de Redis, PostgreSQL, KMS, JWKS e backend (endereço ou porta) | `keycloak` | monitor (só evento nos dois) |
| `possessio-keycloak-keyread` | leitura de chave ou segredo por processo que não é o serviço | `keycloak` | monitor → enforce: Sigkill |
| `possessio-updater-exec` | processo além do binário do serviço (shell incluído) | `updater` | monitor → enforce: Sigkill |
| `possessio-updater-write` | escrita fora dos volumes permitidos | `updater` | monitor (só evento nos dois) |
| `possessio-updater-egress` | connect de saída fora de Redis, PostgreSQL, KMS, JWKS e backend (endereço ou porta) | `updater` | monitor (só evento nos dois) |
| `possessio-updater-keyread` | leitura de chave ou segredo por processo que não é o serviço | `updater` | monitor → enforce: Sigkill |
