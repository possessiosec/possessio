#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Confere, sem credencial, que cada imagem do release.env baixa do registro: pede o token anônimo de pull e lê o
# manifesto pelo digest. Toda imagem do IMAGES do build.sh tem de estar no release.env. Imagem privada (registro que
# exige login) ou ausente reprova, para a release não sair com imagens que ninguém consegue baixar.
#   deploy/container/check-public.sh [release.env]      # roda da raiz do repositório, depois do build.sh --push
set -u
rel=${1:-release.env}
here=$(cd "$(dirname "$0")" && pwd)
[ -f "$rel" ] || { echo "check-public: $rel não existe (rode o build.sh --push antes)" >&2; exit 2; }
accept='application/vnd.oci.image.index.v1+json,application/vnd.docker.distribution.manifest.list.v2+json,application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json'
status=0

# Nomes do IMAGES do build.sh (primeiro campo de cada linha entre IMAGES=' e o apóstrofo de fechamento).
names=$(sed -n "/^IMAGES='/,/'\$/p" "$here/build.sh" | sed "s/^IMAGES='//; s/'\$//" | cut -d'|' -f1)
[ -n "$names" ] || { echo "check-public: lista IMAGES do build.sh não encontrada" >&2; exit 2; }
for n in $names; do
  grep -Eq "^[A-Z_]+=[^@]+/$n@sha256:[0-9a-f]{64}\$" "$rel" || { echo "check-public: $n fora do $rel"; status=1; }
done

while IFS= read -r line; do
  case "$line" in POSSESSIO_*_IMAGE=*@sha256:*) ;; *) continue ;; esac
  ref=${line#*=}; repo=${ref%@*}; dig=${ref#*@}
  host=${repo%%/*}; path=${repo#*/}
  tok=$(curl -fsS --proto =https "https://$host/token?scope=repository:$path:pull" 2>/dev/null \
    | sed -n 's/.*"token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
  if [ -z "$tok" ]; then echo "check-public: $repo privada (o registro não dá token anônimo)"; status=1; continue; fi
  code=$(curl -sS --proto =https -o /dev/null -w '%{http_code}' -I -H "Authorization: Bearer $tok" -H "Accept: $accept" \
    "https://$host/v2/$path/manifests/$dig" 2>/dev/null)
  if [ "$code" = 200 ]; then echo "check-public: $repo@$dig baixa sem login"
  else echo "check-public: $repo@$dig sem download anônimo (HTTP ${code:-sem resposta})"; status=1; fi
done <"$rel"
exit "$status"
