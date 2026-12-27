#!/usr/bin/env bash
# Runs in the one-shot `security` container, before the indexer first starts.
# Replaces the image's demo accounts and adds AiSOC's read-only one.
#
# The indexer loads these files into its security index on first start and not
# again, so a second run would change nothing and is skipped.
set -euo pipefail
umask 077

dir=/usr/share/wazuh-indexer/config/opensearch-security
if [ -e "$dir/.aisoc" ]; then
  echo "accounts already configured"
  exit 0
fi

export OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk
hash_of() { # name of the variable holding the password; never on a command line
  local value
  value=$(bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -env "$1" 2>/dev/null | tail -n1)
  case "$value" in
    '$2y$'*) printf '%s' "$value" ;;
    *) echo "could not hash $1" >&2; return 1 ;;
  esac
}
admin=$(hash_of ADMIN_PASSWORD)
dashboard=$(hash_of DASHBOARD_PASSWORD)
reader=$(hash_of READER_PASSWORD)

cat > "$dir/internal_users.yml" <<EOF
_meta:
  type: "internalusers"
  config_version: 2
admin:
  hash: "$admin"
  reserved: true
  backend_roles: ["admin"]
  description: "Wazuh administrator"
kibanaserver:
  hash: "$dashboard"
  reserved: true
  description: "Wazuh dashboard service account"
aisoc-reader:
  hash: "$reader"
  reserved: true
  opendistro_security_roles: ["aisoc_reader"]
  description: "AiSOC connector, reads alerts only"
EOF

# The stock mapping lets every account write to an index named after itself,
# which would make "read only" untrue.
awk '/^[^ #]/ { skip = ($0 ~ /^own_index:/) } !skip' "$dir/roles_mapping.yml" > /tmp/roles_mapping.yml
cat /tmp/roles_mapping.yml > "$dir/roles_mapping.yml"

if ! grep -q '^aisoc_reader:' "$dir/roles.yml"; then
  cat >> "$dir/roles.yml" <<'EOF'

aisoc_reader:
  reserved: true
  cluster_permissions:
    - "cluster:monitor/health"
  index_permissions:
    - index_patterns: ["wazuh-alerts-*"]
      allowed_actions: ["read"]
EOF
fi

touch "$dir/.aisoc"
chown -R 1000:1000 "$dir"
echo "accounts ready"
