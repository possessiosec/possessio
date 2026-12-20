#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Vault local para quem ainda não tem um (S-0040, BK-CD66): só o Transit com a chave de asserção do gate
# (ecdsa-p256), TLS da CA interna com o nome do compose (vault.example.com), dados em /srv/possessio/vault. É para
# ambiente pequeno e teste: a chave de desselar fica no disco do host (0600, root), então quem é root no host a tem.
# Em produção use o Vault ou o KMS da empresa (deploy/hardening/secrets).
#
#   vault-local.sh up        sobe (ou reaproveita), inicia, dessela, garante Transit, política e token do gate
#   vault-local.sh connect   liga o Vault à rede kms do compose (depois do `up --no-start`, antes do gate subir)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
LOCK="$here/../hardening/images.lock"
D=${POSSESSIO_DATA_DIR:-/srv/possessio}/vault
SEC=${POSSESSIO_SECRETS_DIR:-/etc/possessio/secrets}
CA=${POSSESSIO_LOCAL_CA_DIR:-/etc/possessio/ca}
IMG=$(awk '$1=="vault"{print $2":"$3"@"$4}' "$LOCK")
# Nome completo: o Podman recusa nome curto sem terminal (short-name resolution; achado no Rocky 9).
case "${IMG%%/*}" in *.*|*:*|localhost) ;; *) IMG="docker.io/$IMG" ;; esac
POLICY="$here/../hardening/secrets/vault-policy-gate.hcl"

vx() { docker exec -e VAULT_ADDR=https://127.0.0.1:8200 -e VAULT_CACERT=/vault/tls/ca.crt -e VAULT_TLS_SERVER_NAME=vault.example.com \
  ${VT:+-e VAULT_TOKEN=$VT} possessio-vault vault "$@"; }

up() {
  [ -f "$CA/ca.key" ] || { echo "vault-local: sem CA interna em $CA" >&2; exit 1; }
  install -d -m 0700 -o 100 -g 1000 "$D" "$D/data"
  if [ ! -f "$D/vault.crt" ]; then
    openssl ecparam -name secp384r1 -genkey -noout -out "$D/vault.ec"
    openssl pkcs8 -topk8 -nocrypt -in "$D/vault.ec" -out "$D/vault.key"
    openssl req -new -key "$D/vault.key" -subj /CN=vault.example.com -out "$D/vault.csr"
    printf 'subjectAltName=DNS:vault.example.com,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' >"$D/ext.cnf"
    openssl x509 -req -in "$D/vault.csr" -CA "$CA/ca.crt" -CAkey "$CA/ca.key" -CAcreateserial -days 365 -sha384 \
      -extfile "$D/ext.cnf" -out "$D/vault.crt" 2>/dev/null
    printf 'storage "file" { path = "/vault/data" }\nlistener "tcp" {\n  address = "0.0.0.0:8200"\n  tls_cert_file = "/vault/tls/vault.crt"\n  tls_key_file = "/vault/tls/vault.key"\n}\ndisable_mlock = true\napi_addr = "https://vault.example.com:8200"\n' >"$D/vault.hcl"
    cp "$CA/ca.crt" "$D/ca.crt"
    chown -R 100:1000 "$D"
  fi
  [ "$(docker inspect -f '{{.State.Running}}' possessio-vault 2>/dev/null)" = true ] || {
    docker container rm -f possessio-vault >/dev/null 2>&1 || true
    docker run -d --name possessio-vault --restart unless-stopped --user 100:1000 --cap-drop ALL --read-only \
      --security-opt no-new-privileges:true ${POSSESSIO_SECOPT_DEFAULT:+--security-opt "$POSSESSIO_SECOPT_DEFAULT"} \
      --tmpfs /tmp:size=16m,noexec,nosuid --memory 192m --pids-limit 128 -v "$D:/vault/tls:ro" -v "$D/data:/vault/data" -v "$D/vault.hcl:/vault/config/vault.hcl:ro" \
      -e SKIP_SETCAP=1 --entrypoint vault "$IMG" server -config=/vault/config/vault.hcl >/dev/null
  }
  for _ in $(seq 1 20); do rc=0; vx status >/dev/null 2>&1 || rc=$?; [ "$rc" -le 2 ] && break; sleep 1; done
  VT=""
  umask 077
  if ! [ -s "$D/init.json" ]; then vx operator init -key-shares=1 -key-threshold=1 -format=json >"$D/init.json"; fi
  chown 0:0 "$D/init.json"; chmod 0600 "$D/init.json"
  unseal=$(tr -d '\n ' <"$D/init.json" | sed -n 's/.*"unseal_keys_b64":\["\([^"]*\)".*/\1/p')
  vx operator unseal "$unseal" >/dev/null
  VT=$(tr -d '\n ' <"$D/init.json" | sed -n 's/.*"root_token":"\([^"]*\)".*/\1/p')
  vx secrets enable transit >/dev/null 2>&1 || true
  vx read transit/keys/possessio-gate-assertion >/dev/null 2>&1 || vx write -f transit/keys/possessio-gate-assertion type=ecdsa-p256 >/dev/null
  docker cp "$POLICY" possessio-vault:/tmp/gate.hcl 2>/dev/null || docker exec -i possessio-vault sh -c 'cat > /tmp/gate.hcl' <"$POLICY"
  vx policy write possessio-gate /tmp/gate.hcl >/dev/null
  install -d -m 0700 "$SEC"
  vx token create -policy=possessio-gate -ttl=720h -field=token | install -m 0400 -o 65532 -g 65532 /dev/stdin "$SEC/vault-token"
  echo "vault-local: Transit pronto, token do gate em $SEC/vault-token"
}

connect() {
  net=$(docker network ls --format '{{.Name}}' | grep -E '_kms$' | head -1)
  [ -n "$net" ] || { echo "vault-local: rede kms do compose não encontrada" >&2; exit 1; }
  docker network connect --alias vault.example.com "$net" possessio-vault 2>/dev/null || true
}

case "${1:-}" in up) up ;; connect) connect ;; *) echo "uso: vault-local.sh up|connect" >&2; exit 2 ;; esac
