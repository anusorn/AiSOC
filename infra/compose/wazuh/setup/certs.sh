#!/usr/bin/env bash
# Runs in the one-shot `certs` container. Issues a private CA and one
# certificate per Wazuh service, each into the volume of the only service that
# needs it. Existing certificates are kept, unless their CA is gone.
set -euo pipefail
umask 077

base="/C=US/L=California/O=Wazuh/OU=Wazuh"

if [ ! -s /pki/ca/root-ca.key ]; then
  openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 3650 \
    -keyout /pki/ca/root-ca.key -out /pki/ca/root-ca.pem \
    -subj "/O=AiSOC/CN=AiSOC Wazuh private CA" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
fi

issue() { # directory, service name, numeric owner
  local dir="/pki/$1" name="$2" owner="$3"
  if ! openssl verify -CAfile /pki/ca/root-ca.pem "$dir/server.pem" >/dev/null 2>&1; then
    openssl req -newkey rsa:3072 -nodes -sha256 -subj "$base/CN=$name" \
      -keyout /tmp/server.key -out /tmp/server.csr 2>/dev/null
    printf '%s\n' "subjectAltName=DNS:$name,DNS:localhost" \
      "basicConstraints=CA:FALSE" \
      "keyUsage=critical,digitalSignature,keyEncipherment" \
      "extendedKeyUsage=serverAuth,clientAuth" \
      "subjectKeyIdentifier=hash" \
      "authorityKeyIdentifier=keyid" > /tmp/server.ext
    openssl x509 -req -in /tmp/server.csr -sha256 -days 3650 \
      -CA /pki/ca/root-ca.pem -CAkey /pki/ca/root-ca.key -CAcreateserial \
      -out /tmp/server.pem -extfile /tmp/server.ext 2>/dev/null
    install -m 0400 /tmp/server.key /tmp/server.pem "$dir/"
    echo "issued $name"
  fi
  install -m 0400 /pki/ca/root-ca.pem "$dir/root-ca.pem"
  chown -R "$owner" "$dir"
  chmod 0500 "$dir"
}

# 1000 is the user the indexer and dashboard images run as.
issue indexer wazuh.indexer 1000:1000
issue manager wazuh.manager 0:0
issue dashboard wazuh.dashboard 1000:1000

# The public half, for AiSOC. A CA certificate is not a secret.
chmod 0755 /pki/public
install -m 0444 /pki/ca/root-ca.pem /pki/public/root-ca.pem
echo "certificates ready"
