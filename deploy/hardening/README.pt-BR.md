<!-- Copyright 2026 Under Protection · SPDX-License-Identifier: AGPL-3.0-only -->
# Hardening de implantação (S-0011)

[English](README.md) · **Português (Brasil)**

Implementação de referência de [spec/suite/hardening.pt-BR.md](../../spec/suite/hardening.pt-BR.md) (BK-H10..H51);
status de cada regra no §5. Scripts em bash 3.2, rodados da raiz do repositório, saída 0 = ok e 1 = recusa.

| Caminho | O quê |
|---|---|
| `check-digests.sh` | Recusa referência de imagem só por tag em Dockerfile (`FROM`, com ARG resolvido), Compose e Kubernetes (BK-H21). Sem rede, sem chave |
| `check-runtime.sh` | Recusa serviço do Compose ou workload do Kubernetes sem non-root, raiz só leitura, `cap_drop ALL`, no-new-privileges e seccomp (BK-H11, BK-H12). Sem rede, sem chave |
| `pin-digests.sh`, `images.lock` | Resolve tag → digest no lockfile (`--check` detecta tag que andou, `--rewrite` aplica) (BK-H21, BK-H23) |
| `sign.sh`, `verify.sh`, `trust-policy.txt` | Assinatura de imagens (cosign keyless, SBOM CycloneDX + SPDX, provenance SLSA v1) e verificação por política (BK-H20, BK-H22). Versões das ferramentas de `tools/ci/versions.env` |
| `images/` | Dockerfiles multi-stage em bases Chainguard por digest, sem shell, usuário 65532 (BK-H10) |
| `compose/` | Perfil de produção e `start.sh`, que recusa tag e imagem não verificada antes do `docker compose up` |
| `compose/rollover.sh` | Usado pelo `start.sh`: troca o gate, o WAF, a política do navegador e o Envoy lado a lado, e liga a página de manutenção quando o componente só pode ser trocado no lugar ([operations.pt-BR.md §13](../../spec/suite/operations.pt-BR.md)). `POSSESSIO_ROLLOVER=off` desliga |
| `k8s/` | Base Kustomize e overlay de produção: PodSecurity restricted, securityContext, sidecars do SPIRE e do Vault Agent, NetworkPolicy default-deny (BK-H51), Kyverno verifyImages e require-digest |
| `apparmor/`, `seccomp/` | Perfil `possessio-default`; perfis da borda `possessio-envoy`, `possessio-waf` e seccomp `envoy.json`, `possessio-waf.json`, `possessio-gate.json` (BK-EX30, BK-EX31, BK-EX38) |
| `tetragon/` | `TracingPolicy` por componente (`possessio-<componente>-<motivo>`), monitor e enforce (BK-H31) |
| `mtls/`, `spire/` | mTLS interno (BK-H50): configuração de Redis, PostgreSQL e Envoy, CA de infraestrutura do lab, exemplo de SPIRE |
| `secrets/` | External Secrets, Vault Agent, políticas do Vault e do KMS (BK-H40, BK-H41) |
| `host/` | Bottlerocket, Flatcar e lista CIS Nível 2 (BK-H30) |
| `test/` | `run.sh`: testes offline com stubs de cosign, syft, crane e docker; `POSSESSIO_HARDENING_DOCKER=1` acrescenta as provas em Docker |

```bash
deploy/hardening/test/run.sh
POSSESSIO_HARDENING_DOCKER=1 deploy/hardening/test/run.sh   # constrói a imagem do gate, Redis e PostgreSQL reais em mTLS
deploy/hardening/check-digests.sh && deploy/hardening/check-runtime.sh
```

## Borda: TLS, sandbox e rede separada (BK-EX20..EX37)

Se um exploit novo por pacote de rede pegar o Envoy ou o Coraza, ou um cliente apresentar um certificado malicioso,
a borda é montada para o estrago ficar na borda:

- **TLS** (`check-edge-tls.sh`, BK-EX20..EX23): certificado do cliente validado só pela CA de aparelhos com
  `max_verify_depth: 2`; TLS 1.2..1.3, só suítes ECDHE + AEAD, listas fechadas de curvas e assinaturas (sem SHA-1);
  limites de tamanho e quantidade de cabeçalhos e de streams HTTP/2; XFCC só com `cert` e `uri`. O Envoy não tem
  opção para o tamanho do certificado recebido: o teto é o `max_cert_list` padrão do BoringSSL (100 KiB); o limite
  de 4 KiB da folha é do gate.
- **Sandbox** (`check-edge-sandbox.sh`, BK-EX30, BK-EX31, BK-EX38): `seccomp/envoy.json`, `seccomp/possessio-waf.json`, `seccomp/possessio-gate.json`
  (recusa padrão, allowlist mínima, negação explícita de ptrace, mount, unshare/setns, keyctl, bpf, perf_event_open,
  userfaultfd, io_uring, kexec, módulos, process_vm_*; `clone` sem flags de namespace) e AppArmor `possessio-envoy`,
  `possessio-waf` (sem exec, escrita só no tmpfs, sem socket raw/packet). O seccomp não consegue negar `execve` sem
  quebrar o start do contêiner; o AppArmor nega executar qualquer outra coisa.
- **Admissão** (BK-EX32, BK-EX33): `check-runtime.sh` exige esses perfis para envoy e waf no Compose e no
  Kubernetes; a política Kyverno `possessio-edge-sandbox` recusa pod de borda sem eles.
- **Rede** (`check-edge-isolation.sh`, BK-EX34..EX37): redes do Compose `public`, `edge` (interna: envoy, waf e uma
  perna do gate) e `core` (interna: gate, Redis, PostgreSQL); as NetworkPolicies dão a envoy/waf egress só para gate,
  waf, as rotas públicas de login e enrollment, backend e DNS, e o ingress de Redis/PostgreSQL/CA nunca vem da borda.

**Provado na homologação do S-0040 (2026-11-29, Ubuntu 22.04, kernel 5.15):** os três perfis AppArmor carregam em
enforce, e Envoy e WAF sobem com os perfis seccomp (o do WAF precisou de `statx` e `openat2`); ver
[deploy/container](../container/README.pt-BR.md). Nota anterior, mantida para outros kernels: Rode os dois num host Linux antes de exigir:
`docker run --rm --network none --security-opt seccomp=deploy/hardening/seccomp/envoy.json envoyproxy/envoy:<tag>
--version`, e o AppArmor primeiro em complain. O possessio-waf ainda não tem listener TLS, então o salto Envoy → WAF
é h2 em claro dentro da rede interna. A config do Envoy em Kubernetes é gerada pela CLI (`possessio init`) e não
está neste diretório: confira com `check-edge-tls.sh -`.
