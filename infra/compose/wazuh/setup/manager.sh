#!/usr/bin/env bash
# Run by the Wazuh manager image on every start, before Wazuh itself.
# Edits the image's own ossec.conf in place instead of replacing it, so
# changes made from the dashboard survive a restart.
set -euo pipefail

/usr/bin/python3 - <<'PY'
import re
from pathlib import Path

path = Path("/var/ossec/etc/ossec.conf")
text = path.read_text()
wanted = {
    r"<host>https://[^<]*:9200</host>": "<host>https://wazuh.indexer:9200</host>",
    r"(<certificate_authorities>\s*<ca>)[^<]*(</ca>)": r"\g<1>/etc/wazuh-certs/root-ca.pem\g<2>",
    r"<certificate>[^<]*</certificate>": "<certificate>/etc/wazuh-certs/server.pem</certificate>",
    r"(</certificate>\s*<key>)[^<]*(</key>)": r"\g<1>/etc/wazuh-certs/server.key\g<2>",
    r"<use_password>[^<]*</use_password>": "<use_password>yes</use_password>",
}
for pattern, replacement in wanted.items():
    text, count = re.subn(pattern, replacement, text)
    if not count:
        raise SystemExit(f"ossec.conf has nothing matching {pattern}")
path.write_text(text)
PY

printf '%s\n' "$WAZUH_ENROLLMENT_PASSWORD" > /var/ossec/etc/authd.pass
chown root:wazuh /var/ossec/etc/authd.pass
chmod 0640 /var/ossec/etc/authd.pass
