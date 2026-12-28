#!/usr/bin/env bash
# Run by the Wazuh manager image on every start, before Wazuh itself.
# Edits the image's own ossec.conf in place instead of replacing it, so
# changes made from the dashboard survive a restart.
set -euo pipefail

/usr/bin/python3 - <<'PY'
import ipaddress
import os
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

# What this setup adds, between two markers so each start replaces it.
seconds = int(os.environ["WAZUH_BLOCK_SECONDS"])
if seconds < 1:
    raise SystemExit("WAZUH_BLOCK_SECONDS must be at least 1: Wazuh never lifts a block without a timeout")
allowed = [str(ipaddress.ip_network(item, strict=False)) for item in re.split(r"[\s,]+", os.environ["WAZUH_SYSLOG_ALLOWED"].strip()) if item]
if not allowed:
    raise SystemExit("WAZUH_SYSLOG_ALLOWED is empty; name at least one network")
# The active response is bound to a rule that does not exist. Declaring it puts
# `firewall-drop<seconds>` in ar.conf, which is what lets the API send it; with
# no rule it would also fire by itself on every alert.
added = f"""<!-- aisoc:begin -->
<ossec_config>
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>udp</protocol>
{chr(10).join(f"    <allowed-ips>{network}</allowed-ips>" for network in allowed)}
  </remote>
  <active-response>
    <command>firewall-drop</command>
    <location>local</location>
    <rules_id>119999</rules_id>
    <timeout>{seconds}</timeout>
  </active-response>
</ossec_config>
<!-- aisoc:end -->
"""
text = re.sub(r"<!-- aisoc:begin -->.*?<!-- aisoc:end -->\n?", "", text, flags=re.S).rstrip("\n") + "\n" + added
path.write_text(text)
PY

install -o wazuh -g wazuh -m 0660 /setup/aisoc_rules.xml /var/ossec/etc/rules/aisoc_rules.xml

# The manager API's own certificate is self-signed. AiSOC sends it a password,
# so it gets one from this stack's CA, which AiSOC can verify.
install -d -o wazuh -g wazuh -m 0770 /var/ossec/api/configuration/ssl
install -o wazuh -g wazuh -m 0400 /etc/wazuh-certs/server.pem /var/ossec/api/configuration/ssl/server.crt
install -o wazuh -g wazuh -m 0400 /etc/wazuh-certs/server.key /var/ossec/api/configuration/ssl/server.key

printf '%s\n' "$WAZUH_ENROLLMENT_PASSWORD" > /var/ossec/etc/authd.pass
chown root:wazuh /var/ossec/etc/authd.pass
chmod 0640 /var/ossec/etc/authd.pass
